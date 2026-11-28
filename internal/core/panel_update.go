package core

import (
	"context"
	"net/http"
	"regexp"
	"time"
)

var panelReleaseVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-dev\.\d+-m\d+)?$`)

type PanelUpdateRelease struct {
	Version         string `json:"version"`
	Current         string `json:"current"`
	Repository      string `json:"repository"`
	Tag             string `json:"tag"`
	Preview         bool   `json:"preview"`
	UpdateAvailable bool   `json:"update_available"`
	BlockedReason   string `json:"blocked_reason,omitempty"`
}

func (s *Store) panelUpdateBlocked() (bool, error) {
	// These are the same public task states protected by the installer. The
	// installer still independently checks lower recovery/acknowledgement state.
	for _, table := range []string{"jobs", "runtime_jobs", "mysql_jobs", "mariadb_backup_jobs", "backup_collections", "schedule_cleanup_jobs", "schedule_direct_jobs", "site_schedule_cleanup_jobs", "mariadb_schedule_cleanup_jobs", "acme_orders"} {
		var exists int
		if err := s.DB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
			return false, err
		}
		if exists == 0 {
			continue
		}
		var active int
		if err := s.DB.QueryRow(`SELECT count(*) FROM ` + table + ` WHERE state IN ('queued','running','needs_attention','processing','pending','cleanup_pending')`).Scan(&active); err != nil {
			return false, err
		}
		if active > 0 {
			return true, nil
		}
	}
	return false, nil
}

type PanelUpdateJob struct {
	ID        string             `json:"id"`
	Phase     string             `json:"phase"`
	Release   PanelUpdateRelease `json:"release"`
	CreatedAt string             `json:"created_at"`
	UpdatedAt string             `json:"updated_at"`
	Error     string             `json:"error,omitempty"`
}
type PanelUpdateStatus struct {
	Current        string          `json:"current"`
	Job            *PanelUpdateJob `json:"job"`
	ReusedOriginal bool            `json:"reused_original,omitempty"`
}
type PanelUpdateRequest struct {
	RequestID string `json:"request_id"`
	Version   string `json:"version"`
	Current   string `json:"current"`
}

func (in PanelUpdateRequest) Valid() bool {
	return ValidID(in.RequestID) && panelReleaseVersion.MatchString(in.Version) && panelReleaseVersion.MatchString(in.Current) && len(in.Version) < 64 && len(in.Current) < 64
}
func (a *Server) panelUpdateRoutes(m *http.ServeMux) {
	admin := func(w http.ResponseWriter, u identity) bool {
		access, err := a.Store.UserAccess(u.ID)
		if err != nil || access.Role != "admin" || !containsMenu(access.MenuIDs, "panel-access") {
			fail(w, 403, "仅面板管理员可更新面板")
			return false
		}
		return true
	}
	for _, path := range []string{"status", "check", "requests/{id}"} {
		m.HandleFunc("GET /api/panel-update/"+path, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			if !admin(w, u) {
				return
			}
			target := "/v1/panel-update/" + path
			if path == "requests/{id}" {
				if !ValidID(r.PathValue("id")) {
					fail(w, 400, "更新请求无效")
					return
				}
				target = "/v1/panel-update/requests/" + r.PathValue("id")
			}
			if path == "check" {
				var out PanelUpdateRelease
				if err := a.Executor.Call(r.Context(), "GET", target, nil, &out); err != nil {
					fail(w, 503, "检查更新失败，请稍后重试")
					return
				}
				blocked, err := a.Store.panelUpdateBlocked()
				if err != nil {
					fail(w, 503, "无法核对当前任务，请稍后检查更新")
					return
				}
				if blocked {
					out.BlockedReason = "有安装或维护任务尚未完成，请完成原任务后更新"
				}
				send(w, 200, out)
				return
			}
			var out PanelUpdateStatus
			if err := a.Executor.Call(r.Context(), "GET", target, nil, &out); err != nil {
				fail(w, 503, "暂时无法读取更新状态")
				return
			}
			send(w, 200, out)
		}))
	}
	m.HandleFunc("POST /api/panel-update", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !admin(w, u) {
			return
		}
		var in PanelUpdateRequest
		if !decode(w, r, &in) {
			return
		}
		if !in.Valid() {
			fail(w, 400, "更新请求或版本无效")
			return
		}
		var original PanelUpdateStatus
		if err := a.Executor.Call(r.Context(), "GET", "/v1/panel-update/requests/"+in.RequestID, nil, &original); err != nil {
			fail(w, 503, "无法核对原更新请求，未重新提交")
			return
		}
		if original.Job != nil {
			if original.Job.Release.Version != in.Version || original.Job.Release.Current != in.Current {
				fail(w, 409, "原更新请求内容已变化")
				return
			}
			original.ReusedOriginal = true
			send(w, 202, original)
			return
		}
		blocked, err := a.Store.panelUpdateBlocked()
		if err != nil {
			fail(w, 503, "无法核对当前任务，未提交更新")
			return
		}
		if blocked {
			fail(w, http.StatusLocked, "有安装或维护任务尚未完成，未提交更新")
			return
		}
		if err := a.Store.Audit(u.Username, "panel.update.request", in.RequestID, "requested"); err != nil {
			fail(w, 503, "无法保存更新请求")
			return
		}
		var out PanelUpdateStatus
		// A browser refresh may discard the reply, not cancel dispatch of an
		// already authenticated/audited original request. The fixed bound remains.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
		defer cancel()
		if err := a.Executor.Call(ctx, "POST", "/v1/panel-update", in, &out); err != nil {
			fail(w, 409, "更新请求尚未确认，请读取原请求状态；版本变化时请重新检查")
			return
		}
		send(w, 202, out)
	}))
}
