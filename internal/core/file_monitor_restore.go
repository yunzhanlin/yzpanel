package core

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"local/panel/internal/appcatalog"
)

type FileMonitorRestoreInput struct {
	SiteID      string `json:"site_id"`
	Path        string `json:"path"`
	ExpectedSHA string `json:"expected_sha,omitempty"`
}

type FileMonitorRestoreFile struct {
	SHA  string `json:"sha256"`
	Size int64  `json:"size"`
	Mode uint32 `json:"mode"`
}

type FileMonitorRestoreReport struct {
	SiteID      string                  `json:"site_id"`
	Path        string                  `json:"path"`
	Baseline    FileMonitorRestoreFile  `json:"baseline"`
	Current     *FileMonitorRestoreFile `json:"current"`
	ExpectedSHA string                  `json:"expected_sha"`
	State       string                  `json:"state"`
	PreviousSHA string                  `json:"previous_sha256,omitempty"`
	Undo        bool                    `json:"undo,omitempty"`
	UndoSaved   *bool                   `json:"undo_saved,omitempty"`
	AuditSaved  *bool                   `json:"audit_saved,omitempty"`
}

var fileMonitorRestoreDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func ValidateFileMonitorRestoreInput(in FileMonitorRestoreInput, restore bool) error {
	if !ValidID(in.SiteID) || !ValidFilePath(in.Path, false) {
		return errors.New("请选择网站并填写有效的相对文件路径")
	}
	if restore && !fileMonitorRestoreDigest.MatchString(in.ExpectedSHA) || !restore && in.ExpectedSHA != "" {
		return errors.New("请先核对签名备份和当前文件，再使用核对回执恢复")
	}
	return nil
}

func (a *Server) fileMonitorRestoreRoutes(m *http.ServeMux) {
	for _, action := range []string{"restore-preview", "restore-file", "undo-preview", "undo-file"} {
		m.HandleFunc("POST /api/app-modules/file-monitor/"+action, a.authorize(func(w http.ResponseWriter, r *http.Request, actor identity) {
			w.Header().Set("Cache-Control", "no-store")
			access, err := a.Store.UserAccess(actor.ID)
			if err != nil || !fullAdministrator(access) {
				fail(w, http.StatusForbidden, "文件备份核对与恢复仅完整管理员可操作")
				return
			}
			var in FileMonitorRestoreInput
			if !decode(w, r, &in) {
				return
			}
			undo := action == "undo-preview" || action == "undo-file"
			restore := action == "restore-file" || action == "undo-file"
			if err := ValidateFileMonitorRestoreInput(in, restore); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			if _, err := a.Store.Site(in.SiteID); err != nil {
				fail(w, http.StatusNotFound, "网站不存在")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			var status struct {
				Status SoftwareAppStatus `json:"status"`
			}
			if err := a.Executor.Call(ctx, "GET", "/v1/app-modules/file-monitor", nil, &status); err != nil ||
				!knownInstalledAppModule("file-monitor", status.Status) || !appcatalog.FileMonitorRestoreSupported(status.Status.Version) ||
				undo && status.Status.Version != appcatalog.FileMonitorUndoVersion {
				fail(w, http.StatusConflict, "请先安装支持签名基线恢复的文件监控版本")
				return
			}
			access, err = a.Store.UserAccess(actor.ID)
			if err != nil || !fullAdministrator(access) {
				fail(w, http.StatusForbidden, "管理员授权已改变，请重新登录核对")
				return
			}
			auditAction := "app-module." + action
			var result FileMonitorRestoreReport
			if err := a.Executor.Call(ctx, "POST", "/v1/app-modules/file-monitor/"+action, in, &result); err != nil {
				if restore {
					_ = a.Store.Audit(actor.Username, auditAction, "file-monitor/"+in.SiteID, "unconfirmed")
				}
				fail(w, http.StatusConflict, err.Error())
				return
			}
			if result.SiteID != in.SiteID || result.Path != in.Path || result.Undo != undo || !fileMonitorRestoreDigest.MatchString(result.ExpectedSHA) ||
				(restore && (result.ExpectedSHA != in.ExpectedSHA || result.State != "restored" && result.State != "matches")) ||
				(!restore && result.State != "ready" && result.State != "matches") {
				fail(w, http.StatusConflict, "文件恢复回执无法核对，请重新读取实际状态")
				return
			}
			if restore {
				saved := a.Store.Audit(actor.Username, auditAction, "file-monitor/"+in.SiteID, "succeeded") == nil
				result.AuditSaved = &saved
			}
			send(w, http.StatusOK, result)
		}))
	}
}
