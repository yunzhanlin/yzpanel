package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ArchiveEvidence is a read-only projection. Configurations, filesystem identities,
// and PHP binding contents remain in the private executor records.
type ArchiveEvidence struct {
	SiteID          string `json:"site_id"`
	Domain          string `json:"domain"`
	Slug            string `json:"slug"`
	PHPVersionID    string `json:"php_version_id"`
	Source          string `json:"source"`
	SnapshotSHA     string `json:"snapshot_sha256"`
	JobID           string `json:"job_id"`
	AttemptID       string `json:"attempt_id"`
	OriginalEnabled bool   `json:"original_enabled"`
	Checked         bool   `json:"checked"`
	Detail          string `json:"detail"`
}

type ArchivedSite struct {
	State            string           `json:"state"`
	RestoreJobID     string           `json:"restore_job_id,omitempty"`
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Domain           string           `json:"domain"`
	Slug             string           `json:"slug"`
	PHPVersionID     string           `json:"php_version_id"`
	Domains          []string         `json:"domains"`
	ArchivedAt       string           `json:"archived_at"`
	Integrity        string           `json:"integrity"`
	Detail           string           `json:"detail"`
	Evidence         *ArchiveEvidence `json:"evidence,omitempty"`
	RestoreSupported bool             `json:"restore_supported"`
}

type SiteArchiveInventory struct {
	Items     []ArchivedSite `json:"items"`
	Total     int            `json:"total"`
	Page      int            `json:"page"`
	PageSize  int            `json:"page_size"`
	CheckedAt string         `json:"checked_at,omitempty"`
	Error     string         `json:"error,omitempty"`
}

func (s *Store) SiteArchiveInventory(page, size int, query string) (SiteArchiveInventory, error) {
	out := SiteArchiveInventory{Items: []ArchivedSite{}, Page: page, PageSize: size}
	if page < 1 || page > 1000000 || (size != 10 && size != 20 && size != 50) || len([]rune(query)) > 100 {
		return out, errors.New("归档查询参数无效")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	const where = ` FROM site_archives a JOIN sites s ON s.id=a.site_id WHERE s.status IN ('archived','restoring','needs_attention') AND (instr(lower(s.name),lower(?))>0 OR instr(lower(a.original_domain),lower(?))>0 OR instr(lower(a.original_slug),lower(?))>0)`
	if e = tx.QueryRow(`SELECT count(*)`+where, query, query, query).Scan(&out.Total); e != nil {
		return out, e
	}
	rows, e := tx.Query(`SELECT s.id,s.name,a.original_domain,a.original_slug,a.php_version_id,a.archived_at,s.settings_json,s.status,COALESCE((SELECT id FROM jobs WHERE site_id=s.id AND kind='restore_archive' ORDER BY rowid DESC LIMIT 1),'')`+where+` ORDER BY a.archived_at DESC,s.id LIMIT ? OFFSET ?`, query, query, query, size, (page-1)*size)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var item ArchivedSite
		var raw string
		if e = rows.Scan(&item.ID, &item.Name, &item.Domain, &item.Slug, &item.PHPVersionID, &item.ArchivedAt, &raw, &item.State, &item.RestoreJobID); e != nil {
			rows.Close()
			return out, e
		}
		var settings SiteSettings
		if e = json.Unmarshal([]byte(raw), &settings); e != nil {
			rows.Close()
			return out, errors.New("归档网站的设置记录损坏")
		}
		item.Domains = append([]string{}, settings.Domains...)
		item.Integrity, item.Detail = "unavailable", "恢复资料尚未核对"
		archivePendingPresentation(&item)
		out.Items = append(out.Items, item)
	}
	e = rows.Err()
	e = errors.Join(e, rows.Close())
	if e != nil {
		return out, e
	}
	return out, tx.Commit()
}

func archivePendingPresentation(item *ArchivedSite) bool {
	if item.State == "restoring" || item.State == "needs_attention" {
		item.Integrity, item.Evidence, item.RestoreSupported = item.State, nil, false
		item.Detail = "原恢复任务尚在执行，保留网站资料与资源预留，请查看任务进度"
		if item.State == "needs_attention" {
			item.Detail = "原恢复任务需要核对，保留网站资料与资源预留，请查看任务详情"
		}
		return true
	}
	return false
}

func joinArchiveEvidence(out *SiteArchiveInventory, evidence []ArchiveEvidence) error {
	requested := map[string]bool{}
	for _, item := range out.Items {
		if item.State == "" || item.State == "archived" {
			requested[item.ID] = true
		}
	}
	byID := map[string]ArchiveEvidence{}
	for _, v := range evidence {
		if !ValidID(v.SiteID) || !requested[v.SiteID] || byID[v.SiteID].SiteID != "" || (v.Source != "manifest" && v.Source != "legacy_transaction") || !ValidID(v.JobID) || !ValidID(v.AttemptID) || len(v.SnapshotSHA) != 64 || !ValidID(v.SnapshotSHA[:32]) || !ValidID(v.SnapshotSHA[32:]) {
			return errors.New("执行服务返回了无效的归档资料清单")
		}
		byID[v.SiteID] = v
	}
	for i := range out.Items {
		item := &out.Items[i]
		if archivePendingPresentation(item) {
			continue
		}
		v, found := byID[item.ID]
		if !found {
			item.Integrity, item.Detail = "missing", "未找到对应的恢复资料；保留原文件，不能自动恢复"
			continue
		}
		if v.Domain != item.Domain || v.Slug != item.Slug || v.PHPVersionID != item.PHPVersionID {
			item.Integrity, item.Detail = "mismatch", "原域名、站点标识或 PHP 版本与恢复资料不一致，请先核对"
			continue
		}
		item.Evidence = &v
		item.Integrity, item.Detail = "changed", v.Detail
		if v.Checked {
			item.Integrity, item.Detail = "verified", "已核对归档目录、配置和 PHP 停用状态"
		}
	}
	return nil
}

func (a *Server) siteArchiveInventoryRoutes(m *http.ServeMux) {
	a.siteArchiveRestorePreviewRoutes(m)
	m.HandleFunc("GET /api/sites/archives", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		// This global inventory is intentionally restricted to administrators;
		// it must not disclose archived domains to scoped site accounts.
		role, _, roleError := a.Store.appUserRole(u.ID)
		if roleError != nil || role != "admin" {
			fail(w, 403, "只有管理员可以查看已归档网站")
			return
		}
		q := r.URL.Query()
		for key, values := range q {
			if (key != "page" && key != "page_size" && key != "q") || len(values) != 1 {
				fail(w, 400, "归档查询参数无效")
				return
			}
		}
		page, size := 1, 20
		var e error
		if q.Has("page") {
			page, e = strconv.Atoi(q.Get("page"))
		}
		if e == nil && q.Has("page_size") {
			size, e = strconv.Atoi(q.Get("page_size"))
		}
		if e != nil {
			fail(w, 400, "归档查询参数无效")
			return
		}
		query := strings.TrimSpace(q.Get("q"))
		if page < 1 || page > 1000000 || (size != 10 && size != 20 && size != 50) || len([]rune(query)) > 100 {
			fail(w, 400, "归档查询参数无效")
			return
		}
		out, e := a.Store.SiteArchiveInventory(page, size, query)
		if e != nil {
			fail(w, 500, e.Error())
			return
		}
		if len(out.Items) == 0 {
			send(w, 200, out)
			return
		}
		ids := []string{}
		for _, item := range out.Items {
			if item.State == "archived" {
				ids = append(ids, item.ID)
			}
		}
		if len(ids) == 0 {
			send(w, 200, out)
			return
		}
		var evidence []ArchiveEvidence
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		e = a.Executor.Call(ctx, "GET", "/v1/sites/archives?ids="+url.QueryEscape(strings.Join(ids, ",")), nil, &evidence)
		if e == nil {
			e = joinArchiveEvidence(&out, evidence)
		}
		if e != nil {
			out.Error = "恢复资料暂时无法核对：" + e.Error()
			for i := range out.Items {
				if archivePendingPresentation(&out.Items[i]) {
					continue
				}
				out.Items[i].Integrity, out.Items[i].Detail, out.Items[i].Evidence = "unavailable", "保留归档记录，请稍后重新核对", nil
			}
		} else {
			out.CheckedAt = Now()
		}
		send(w, 200, out)
	}))
}
