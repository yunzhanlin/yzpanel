package core

import (
	"fmt"
	"net/http"
)

type SiteQuota struct {
	Project uint32 `json:"project"`
	Used    uint64 `json:"used_bytes"`
	Limit   uint64 `json:"limit_kib"`
}

type SiteQuotaChange struct {
	Project  uint32  `json:"project"`
	Expected *uint64 `json:"expected_kib"`
	Limit    *uint64 `json:"limit_mib"`
}

func (q SiteQuotaChange) Valid() bool {
	return q.Project > 0 && q.Expected != nil && q.Limit != nil && *q.Limit <= 104857600
}

func (a *Server) siteQuota(w http.ResponseWriter, r *http.Request, u identity) {
	access, e := a.Store.UserAccess(u.ID)
	if e != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, 403, "磁盘配额需要完整管理员权限")
		return
	}
	id := r.PathValue("id")
	site, e := a.Store.Site(id)
	if e != nil || !ValidID(id) || site.Settings.Mode != "files" {
		fail(w, 404, "未找到文件站点")
		return
	}
	var body any
	var action string
	if r.Method == http.MethodPost {
		var change SiteQuotaChange
		if !decode(w, r, &change) {
			return
		}
		if !change.Valid() {
			fail(w, 400, "请填写有效的磁盘配额")
			return
		}
		body = change
		action = fmt.Sprintf("project=%d old_kib=%d new_mib=%d", change.Project, *change.Expected, *change.Limit)
		if a.Store.Audit(u.Username, "site.quota.request", id, action) != nil {
			fail(w, 503, "无法记录配额申请")
			return
		}
	}
	var status SiteQuota
	e = a.Executor.Call(r.Context(), r.Method, "/v1/sites/"+id+"/quota", body, &status)
	if body != nil {
		outcome := "verified"
		if e != nil {
			outcome = "unconfirmed"
		}
		if a.Store.Audit(u.Username, "site.quota."+outcome, id, action) != nil {
			fail(w, 503, "配额结果未记录，请刷新核对")
			return
		}
	}
	if e != nil {
		fail(w, 409, e.Error())
		return
	}
	send(w, 200, status)
}
