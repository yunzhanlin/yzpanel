package core

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

type SystemCleanupRequest struct {
	Days     int      `json:"days"`
	Category string   `json:"category"`
	IDs      []string `json:"ids"`
	Confirm  string   `json:"confirm"`
}
type CleanupFile struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}
type SystemCleanupResult struct {
	Files   []CleanupFile `json:"files"`
	Removed int           `json:"removed"`
	Bytes   int64         `json:"bytes"`
	Limited bool          `json:"limited"`
	Skipped int           `json:"skipped"`
}

func (v SystemCleanupRequest) Valid(apply bool) bool {
	if v.Days != 7 && v.Days != 30 && v.Days != 90 && v.Days != 180 {
		return false
	}
	if v.Category != "apt" && v.Category != "web" && v.Category != "temp" {
		return false
	}
	if !apply {
		return len(v.IDs) == 0 && v.Confirm == ""
	}
	if len(v.IDs) < 1 || len(v.IDs) > 50 || v.Confirm != "DELETE" {
		return false
	}
	seen := map[string]bool{}
	for _, id := range v.IDs {
		if !ValidID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func (a *Server) systemCleanupRoutes(m *http.ServeMux) {
	for _, op := range []string{"preview", "apply"} {
		m.HandleFunc("POST /api/app-modules/disk-analysis/cleanup/"+op, a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			access, e := hostDiskAuthority(ctx, a.Store.DB, u.ID)
			if e != nil || len(access.SiteIDs) > 0 {
				fail(w, 403, "需要完整主机管理员权限")
				return
			}
			var req SystemCleanupRequest
			if !decode(w, r, &req) {
				return
			}
			if !req.Valid(op == "apply") {
				fail(w, 400, "清理范围或确认信息无效")
				return
			}
			var result SystemCleanupResult
			if op == "apply" && a.Store.Audit(u.Username, "disk.cleanup", req.Category, fmt.Sprintf("requested=%d", len(req.IDs))) != nil {
				fail(w, 503, "无法记录清理请求")
				return
			}
			if a.Executor.Call(ctx, "POST", "/v1/disk-cleanup/"+op, req, &result) != nil {
				if op == "apply" {
					a.Store.Audit(u.Username, "disk.cleanup", req.Category, "unconfirmed")
				}
				fail(w, 409, "目录不可用、缓存正被占用或文件已变化，请重新扫描核对")
				return
			}
			if op == "apply" {
				a.Store.Audit(u.Username, "disk.cleanup", req.Category, fmt.Sprintf("removed=%d skipped=%d bytes=%d", result.Removed, result.Skipped, result.Bytes))
			}
			send(w, 200, result)
		}))
	}
}
