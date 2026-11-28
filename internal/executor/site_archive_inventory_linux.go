//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"strings"
)

func (s *Service) siteArchiveInventoryRoute(m *http.ServeMux) {
	m.HandleFunc("GET /v1/sites/archives", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if len(q) != 1 || len(q["ids"]) != 1 {
			respond(w, 400, map[string]string{"error": "归档查询身份无效"})
			return
		}
		ids := strings.Split(q.Get("ids"), ",")
		if len(ids) == 0 || len(ids) > 50 {
			respond(w, 400, map[string]string{"error": "归档查询数量超限"})
			return
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !core.ValidID(id) || seen[id] {
				respond(w, 400, map[string]string{"error": "归档查询身份无效"})
				return
			}
			seen[id] = true
		}
		out, e := s.siteArchiveInventory(r.Context(), ids)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, out)
	})
}

func (s *Service) siteArchiveInventory(ctx context.Context, ids []string) ([]core.ArchiveEvidence, error) {
	byID, e := s.trustedSiteArchiveSources()
	if e != nil {
		return nil, e
	}
	out := []core.ArchiveEvidence{}
	for _, id := range ids {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		source, found := byID[id]
		if !found {
			continue
		}
		v := source.record
		tr := &siteArchiveTransition{s: s, record: v}
		item := archiveEvidence(source)
		// Never use verifyTarget here: it reloads Nginx. Listing archives must
		// neither promote old records nor start, stop, enable, or reload a service.
		e = tr.verifyArchivedReadOnly(ctx)
		item.Checked = e == nil
		if e != nil {
			item.Detail = e.Error()
		}
		out = append(out, item)
	}
	return out, nil
}

type siteArchiveSource struct {
	record siteArchiveRecord
	kind   string
}

func archiveEvidence(source siteArchiveSource) core.ArchiveEvidence {
	v := source.record
	return core.ArchiveEvidence{SiteID: v.Request.Site.ID, Domain: v.Request.Site.Domain, Slug: v.Request.Site.Slug, PHPVersionID: v.Request.Site.PHPVersionID, Source: source.kind, SnapshotSHA: v.SHA, JobID: v.Request.JobID, AttemptID: v.Request.AttemptID, OriginalEnabled: v.Request.Enabled}
}

func (s *Service) trustedSiteArchiveSources() (map[string]siteArchiveSource, error) {
	retained, e := readSiteArchiveManifests(s.siteArchiveManifestDir())
	if e != nil {
		return nil, e
	}
	transactions, e := readSiteArchiveTransactions(s.siteArchiveTransactionDir())
	if e != nil {
		return nil, e
	}
	byID := map[string]siteArchiveSource{}
	for _, v := range retained {
		byID[v.Request.Site.ID] = siteArchiveSource{v, "manifest"}
	}
	for _, v := range transactions {
		if v.Phase != "committed" || v.Result.Status != "archived" || v.Result.Restored {
			continue
		}
		old, found := byID[v.Request.Site.ID]
		if found && old.record.SHA != v.SHA {
			return nil, errors.New("同一网站存在不同的归档资料，请先核对")
		}
		if !found {
			byID[v.Request.Site.ID] = siteArchiveSource{v, "legacy_transaction"}
		}
	}
	return byID, nil
}

func (t *siteArchiveTransition) verifyArchivedReadOnly(ctx context.Context) error {
	if e := t.verifyFiles(true); e != nil {
		return e
	}
	if e := t.checkBinding(true); e != nil {
		return e
	}
	if exists(t.binding()) {
		return errors.New("归档后仍存在生效 PHP 绑定")
	}
	if t.record.Request.Site.PHPVersionID != "" {
		intent, e := t.s.poolIntent(ctx, t.record.Request.Site)
		if e != nil {
			return e
		}
		if intent.active || intent.enabled {
			return errors.New("已归档 PHP 池仍运行或开机启用")
		}
		return t.s.poolStopped(ctx, t.record.Request.Site)
	}
	return nil
}
