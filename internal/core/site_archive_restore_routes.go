package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

func (a *Server) siteArchiveRestoreExecutionRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/sites/archives/{id}/restore", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		role, _, err := a.Store.appUserRole(u.ID)
		if err != nil || role != "admin" {
			fail(w, 403, "只有管理员可以恢复归档网站")
			return
		}
		var in struct {
			Digest string `json:"expected_snapshot_sha256"`
			Domain string `json:"confirm_domain"`
		}
		if !decode(w, r, &in) {
			return
		}
		id, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
		if r.URL.RawQuery != "" || !ValidID(id) || !siteApplyACKDigestPattern.MatchString(in.Digest) || !ValidDomain(in.Domain) || key == "" || len(key) > 128 {
			fail(w, 400, "恢复网站、原快照摘要、完整主域名或幂等键无效")
			return
		}
		// A lost response may be retried after Root consumed the old source.
		// Return only the identical persisted job; a changed key payload fails.
		job, err := archiveRestoreIdempotentJob(a.Store.DB, id, in.Digest, in.Domain, key)
		if err == nil {
			send(w, 202, map[string]string{"job_id": job})
			return
		}
		if !errors.Is(err, sql.ErrNoRows) {
			fail(w, 409, err.Error())
			return
		}
		if _, _, err = archivedSiteForRestore(a.Store.DB, id); err != nil {
			fail(w, 409, "网站归档状态已变化，请重新核对")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		var plan SiteArchiveRestorePlan
		if err = a.Executor.Call(ctx, "GET", "/v1/sites/"+id+"/archive-restore-plan", nil, &plan); err != nil {
			fail(w, 503, "恢复资料暂时无法核对："+err.Error())
			return
		}
		if err = ctx.Err(); err != nil {
			fail(w, 503, "恢复核对已中断，请重新核对")
			return
		}
		job, err = a.Store.queueSiteArchiveRestore(id, in.Digest, in.Domain, key, u.Username, plan)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": job})
	}))
}
