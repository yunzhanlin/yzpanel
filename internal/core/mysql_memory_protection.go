package core

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type MySQLMemoryProtection struct {
	ServerID            string `json:"server_id"`
	ReleaseID           string `json:"release_id"`
	Revision            string `json:"revision"`
	Enabled             bool   `json:"enabled"`
	EffectiveAdjustment *int   `json:"effective_adjustment,omitempty"`
}

type MySQLMemoryProtectionRequest struct {
	ReleaseID        string `json:"release_id"`
	ExpectedRevision string `json:"expected_revision"`
	Enabled          *bool  `json:"enabled"`
}

func (in MySQLMemoryProtectionRequest) Valid() bool {
	return validTuningMySQLRelease(in.ReleaseID) && ValidID(in.ExpectedRevision) && in.Enabled != nil
}

func (out MySQLMemoryProtection) Matches(server DatabaseServer) bool {
	return out.ServerID == server.ID && out.ReleaseID == server.ReleaseID && ValidID(out.Revision) &&
		(out.EffectiveAdjustment == nil || *out.EffectiveAdjustment >= -1000 && *out.EffectiveAdjustment <= 1000)
}

func (a *Server) mysqlMemoryProtection(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 内存保护限完整主机管理员")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil || a.Executor == nil || server.Status != "running" && server.Status != "stopped" {
		fail(w, http.StatusConflict, "请先核对 MySQL 实例状态")
		return
	}
	var in MySQLMemoryProtectionRequest
	var body any
	if r.Method == http.MethodPost {
		if !decode(w, r, &in) {
			return
		}
		if !in.Valid() {
			fail(w, http.StatusBadRequest, "内存保护参数无效")
			return
		}
		if in.ReleaseID != server.ReleaseID {
			fail(w, http.StatusConflict, "MySQL 实例版本已变化，请刷新")
			return
		}
		if err := a.Store.Audit(u.Username, "mysql.memory_protection.requested", id, in.ExpectedRevision); err != nil {
			fail(w, http.StatusServiceUnavailable, "无法记录内存保护操作")
			return
		}
		body = in
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var out MySQLMemoryProtection
	err = a.Executor.Call(ctx, r.Method, "/v1/databases/instances/"+id+"/memory-protection", body, &out)
	if err != nil || !out.Matches(server) || in.Enabled != nil && out.Enabled != *in.Enabled {
		var rejected *ExecutorHTTPError
		if errors.As(err, &rejected) && rejected.Status == http.StatusConflict {
			fail(w, http.StatusConflict, "MySQL 实例正在维护或设置已变化，请刷新")
			return
		}
		fail(w, http.StatusServiceUnavailable, "无法核对 MySQL 内存保护设置，请刷新")
		return
	}
	if in.Enabled != nil {
		if err := a.Store.Audit(u.Username, "mysql.memory_protection.saved", id, out.Revision); err != nil {
			fail(w, http.StatusServiceUnavailable, "已读回设置，但操作记录写入失败，请刷新")
			return
		}
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "MySQL 设置权限已变化，请刷新")
		return
	}
	send(w, http.StatusOK, out)
}
