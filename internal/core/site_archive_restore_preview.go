package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"reflect"
	"time"
)

type ArchiveRestoreCheck struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// SiteArchiveRestorePlan is sent only over the private executor socket. It
// contains the frozen original site, never the configuration or binding bytes.
type SiteArchiveRestorePlan struct {
	// Only the installed Root executor advertises its restore capability.
	Support         bool                  `json:"restore_supported"`
	Site            Site                  `json:"site"`
	Evidence        ArchiveEvidence       `json:"evidence"`
	PoolActive      bool                  `json:"original_pool_active"`
	PoolEnabled     bool                  `json:"original_pool_enabled"`
	ApacheReleaseID string                `json:"apache_release_id,omitempty"`
	CertificateID   string                `json:"certificate_id,omitempty"`
	CertificateSHA  string                `json:"certificate_chain_sha256,omitempty"`
	Checks          []ArchiveRestoreCheck `json:"checks"`
}

type SiteArchiveRestorePreview struct {
	Site                ArchivedSite          `json:"site"`
	Checks              []ArchiveRestoreCheck `json:"checks"`
	CheckedAt           string                `json:"checked_at,omitempty"`
	PrerequisitesMet    bool                  `json:"prerequisites_met"`
	RestoreSupported    bool                  `json:"restore_supported"`
	OriginalPoolActive  *bool                 `json:"original_pool_active,omitempty"`
	OriginalPoolEnabled *bool                 `json:"original_pool_enabled,omitempty"`
}

type archiveRowReader interface{ QueryRow(string, ...any) *sql.Row }

func archivedSiteForRestore(q archiveRowReader, id string) (Site, ArchivedSite, error) {
	var site Site
	var item ArchivedSite
	var raw string
	if !ValidID(id) {
		return site, item, sql.ErrNoRows
	}
	e := q.QueryRow(`SELECT s.id,s.name,a.original_domain,a.original_slug,a.php_version_id,a.runtime_instance_id,s.created_at,s.updated_at,s.settings_json,s.settings_revision,a.archived_at FROM sites s JOIN site_archives a ON a.site_id=s.id WHERE s.id=? AND s.status='archived'`, id).Scan(&site.ID, &site.Name, &site.Domain, &site.Slug, &site.PHPVersionID, &site.RuntimeInstanceID, &site.CreatedAt, &site.UpdatedAt, &raw, &site.SettingsRevision, &item.ArchivedAt)
	if e != nil {
		return site, item, e
	}
	if e = json.Unmarshal([]byte(raw), &site.Settings); e != nil {
		return site, item, errors.New("归档网站的设置记录损坏")
	}
	site.Settings = DefaultSiteSettings(site.Settings)
	site.Status = "archived"
	item.ID, item.Name, item.Domain, item.Slug, item.PHPVersionID = site.ID, site.Name, site.Domain, site.Slug, site.PHPVersionID
	item.State = "archived"
	item.Domains = append([]string{}, site.Settings.Domains...)
	item.Integrity, item.Detail = "unavailable", "恢复资料尚未核对"
	return site, item, nil
}

func archiveRestoreCheck(key, label string, e error) ArchiveRestoreCheck {
	c := ArchiveRestoreCheck{Key: key, Label: label, State: "pass", Detail: "已核对"}
	if e != nil {
		c.State, c.Detail = "blocked", e.Error()
	}
	return c
}

func validateArchiveRestorePlan(item ArchivedSite, plan SiteArchiveRestorePlan) error {
	out := SiteArchiveInventory{Items: []ArchivedSite{item}}
	if e := joinArchiveEvidence(&out, []ArchiveEvidence{plan.Evidence}); e != nil {
		return e
	}
	if plan.Site.Settings.WebServer == "apache" {
		if release, found := runtimecatalog.Find(plan.ApacheReleaseID); !found || release.Family != "apache" {
			return errors.New("原 Apache 精确版本回执无效")
		}
	} else if plan.ApacheReleaseID != "" {
		return errors.New("恢复运行时回执与原网站类型不符")
	}
	if out.Items[0].Integrity == "mismatch" || plan.Site.ID != item.ID || plan.Site.Domain != item.Domain || plan.Site.Slug != item.Slug || plan.Site.PHPVersionID != item.PHPVersionID {
		return errors.New("原网站身份与执行服务的恢复资料不一致")
	}
	keys := map[string]bool{"archive_files": false, "archive_pool": false, "managed_domains": false, "runtime_files": false, "certificate_files": false, "shared_operations": false}
	passed := map[string]bool{}
	if len(plan.Checks) != len(keys) {
		return errors.New("恢复检查项目不完整")
	}
	for _, c := range plan.Checks {
		seen, found := keys[c.Key]
		if !found || seen || c.State != "pass" && c.State != "blocked" || c.Detail == "" || len(c.Detail) > 4096 {
			return errors.New("恢复检查回执无效")
		}
		keys[c.Key], passed[c.Key] = true, c.State == "pass"
	}
	if plan.Evidence.Checked != (passed["archive_files"] && passed["archive_pool"]) {
		return errors.New("归档完整性回执不一致")
	}
	if plan.Site.Settings.TLS == nil {
		if plan.CertificateID != "" || plan.CertificateSHA != "" {
			return errors.New("恢复证书回执归属无效")
		}
	} else if passed["certificate_files"] && (plan.CertificateID != plan.Site.Settings.TLS.CertificateID || len(plan.CertificateSHA) != 64 || !ValidID(plan.CertificateSHA[:32]) || !ValidID(plan.CertificateSHA[32:])) {
		return errors.New("恢复证书摘要回执无效")
	}
	return nil
}

func (s *Store) SiteArchiveRestorePreview(id string, plan *SiteArchiveRestorePlan, rootError error) (SiteArchiveRestorePreview, error) {
	out := SiteArchiveRestorePreview{Checks: []ArchiveRestoreCheck{}}
	tx, e := s.DB.Begin()
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	out, e = siteArchiveRestorePreviewTx(tx, id, plan, rootError)
	if e != nil {
		return out, e
	}
	return out, tx.Commit()
}

func siteArchiveRestorePreviewTx(tx *sql.Tx, id string, plan *SiteArchiveRestorePlan, rootError error) (SiteArchiveRestorePreview, error) {
	out := SiteArchiveRestorePreview{Checks: []ArchiveRestoreCheck{}}
	site, item, e := archivedSiteForRestore(tx, id)
	if e != nil {
		return out, e
	}
	out.Site = item
	add := func(key, label string, e error) { out.Checks = append(out.Checks, archiveRestoreCheck(key, label, e)) }
	if rootError == nil && plan != nil {
		rootError = validateArchiveRestorePlan(item, *plan)
	}
	if rootError != nil || plan == nil {
		message := "执行服务未返回恢复资料"
		if rootError != nil {
			message = rootError.Error()
		}
		out.Checks = append(out.Checks, ArchiveRestoreCheck{Key: "source", Label: "归档恢复资料", State: "unavailable", Detail: message})
	} else {
		v := SiteArchiveInventory{Items: []ArchivedSite{item}}
		_ = joinArchiveEvidence(&v, []ArchiveEvidence{plan.Evidence})
		out.Site = v.Items[0]
		out.RestoreSupported, out.Site.RestoreSupported = plan.Support, plan.Support
		out.OriginalPoolActive, out.OriginalPoolEnabled = &plan.PoolActive, &plan.PoolEnabled
		add("source", "归档恢复资料", nil)
		// Public labels are fixed here. Root may supply only the six checked
		// states, never arbitrary UI content or private snapshot fields.
		labels := map[string]string{"archive_files": "归档目录与配置", "archive_pool": "PHP 池停用状态", "managed_domains": "面板网站配置中的域名", "runtime_files": "网站运行时与扩展文件", "certificate_files": "服务器证书文件", "shared_operations": "共享网站任务状态"}
		for _, c := range plan.Checks {
			c.Label = labels[c.Key]
			out.Checks = append(out.Checks, c)
		}
		original := plan.Site
		original.Settings = DefaultSiteSettings(original.Settings)
		original.Status, original.UpdatedAt = site.Status, site.UpdatedAt
		if !reflect.DeepEqual(site, original) {
			add("identity", "原网站设置与身份", errors.New("网站名称、创建时间、PHP 实例或完整设置与归档快照不一致"))
		} else {
			add("identity", "原网站设置与身份", nil)
		}
	}
	valid := ValidateSite(site.Name, site.Slug)
	if valid == nil && !ValidDomain(site.Domain) {
		valid = errors.New("原主域名无效")
	}
	if valid == nil {
		valid = ValidateSiteSettings(site.Settings, site.Domain, site.PHPVersionID)
	}
	if valid == nil && site.RuntimeInstanceID != PHPInstanceID(site) {
		valid = errors.New("原 PHP 实例与网站设置不一致")
	}
	if valid == nil && (site.Settings.WebServer != "nginx" && site.Settings.WebServer != "apache" || site.Settings.Mode != "files") {
		valid = errors.New("恢复仅支持 Nginx 或 Apache 文件网站；代理及应用关联需要单独核对")
	}
	var bindings int
	if e = tx.QueryRow(`SELECT count(*) FROM app_site_bindings WHERE site_id=?`, id).Scan(&bindings); e != nil {
		return out, e
	}
	if bindings != 0 {
		valid = errors.New("原网站仍有关联应用记录，须先单独核对")
	}
	add("settings", "原网站设置", valid)
	var n int
	if e = tx.QueryRow(`SELECT count(*) FROM sites WHERE id!=? AND slug=?`, id, site.Slug).Scan(&n); e != nil {
		return out, e
	}
	var conflict error
	if n > 0 {
		conflict = errors.New("原站点标识已被另一个网站占用")
	}
	add("slug", "原站点标识可用", conflict)
	conflict = nil
	for _, domain := range append([]string{site.Domain}, site.Settings.Domains...) {
		if e = tx.QueryRow(`SELECT (SELECT count(*) FROM sites WHERE id!=? AND domain=?)+(SELECT count(*) FROM site_domains WHERE site_id!=? AND domain=?)`, id, domain, id, domain).Scan(&n); e != nil {
			return out, e
		}
		if n > 0 {
			conflict = errors.New("域名 " + domain + " 已被另一个网站或待执行设置占用")
			break
		}
	}
	add("domains", "主域名和附加域名可用", conflict)
	if e = tx.QueryRow(`SELECT (SELECT count(*) FROM jobs WHERE site_id=? AND state IN ('queued','running','needs_attention'))+(SELECT count(*) FROM site_apply_acknowledgements WHERE site_id=? AND state='pending')`, id, id).Scan(&n); e != nil {
		return out, e
	}
	conflict = nil
	if n > 0 {
		conflict = errors.New("该网站仍有待执行、待核对或待确认任务")
	}
	add("jobs", "网站任务状态", conflict)
	conflict = nil
	if site.PHPVersionID != "" {
		if e = tx.QueryRow(`SELECT count(*) FROM runtime_installations i WHERE i.id=? AND i.status='installed' AND NOT EXISTS(SELECT 1 FROM runtime_jobs j WHERE j.target_id=i.id AND j.kind IN ('retire_runtime','restore_runtime') AND j.state IN ('queued','running','needs_attention'))`, site.PHPVersionID).Scan(&n); e != nil {
			return out, e
		}
		if n != 1 {
			conflict = errors.New("原 PHP 精确版本尚未安装或正在变更")
		}
	}
	add("php", "PHP 安装记录", conflict)
	if site.PHPVersionID == "" {
		out.Checks[len(out.Checks)-1].Detail = "静态网站，无需安装 PHP"
	}
	if site.Settings.WebServer == "apache" {
		conflict = nil
		if plan == nil || rootError != nil {
			conflict = errors.New("原 Apache 精确版本尚未获得可信回执")
		} else if e = tx.QueryRow(`SELECT count(*) FROM runtime_installations i WHERE i.id=? AND i.status='installed' AND NOT EXISTS(SELECT 1 FROM runtime_jobs j WHERE j.target_id=i.id AND j.kind IN ('retire_runtime','restore_runtime') AND j.state IN ('queued','running','needs_attention'))`, plan.ApacheReleaseID).Scan(&n); e != nil {
			return out, e
		} else if n != 1 {
			conflict = errors.New("原 Apache 精确版本尚未安装或正在变更")
		}
		add("apache", "Apache 安装记录", conflict)
	}
	conflict = nil
	if site.Settings.TLS != nil {
		var cert Certificate
		var metadata string
		e = tx.QueryRow(`SELECT certificate_pem,metadata FROM certificates WHERE id=?`, site.Settings.TLS.CertificateID).Scan(&cert.PEM, &metadata)
		if e == nil {
			pem := cert.PEM
			e = json.Unmarshal([]byte(metadata), &cert)
			cert.PEM = pem
		}
		if e != nil {
			conflict = errors.New("原证书记录不存在或无法读取")
		} else if cert.ID != site.Settings.TLS.CertificateID || Hash(cert.PEM) != cert.ChainSHA {
			conflict = errors.New("原证书记录身份或摘要不一致")
		} else if e = cert.ValidateDomains(site.Domain, site.Settings.Domains, time.Now()); e != nil {
			conflict = e
		} else if plan != nil && rootError == nil && (plan.CertificateID != site.Settings.TLS.CertificateID || plan.CertificateSHA != cert.ChainSHA) {
			conflict = errors.New("数据库证书与服务器证书摘要不一致")
		}
	}
	add("tls", "证书有效期及域名覆盖", conflict)
	if site.Settings.TLS == nil {
		out.Checks[len(out.Checks)-1].Detail = "原网站未配置 HTTPS，无需恢复证书"
	}
	if rootError == nil && plan != nil {
		out.CheckedAt = Now()
	}
	out.PrerequisitesMet = len(out.Checks) > 0
	for _, c := range out.Checks {
		if c.State != "pass" {
			out.PrerequisitesMet = false
		}
	}
	return out, nil
}

func (a *Server) siteArchiveRestorePreviewRoutes(m *http.ServeMux) {
	a.siteArchiveRestoreExecutionRoutes(m)
	m.HandleFunc("GET /api/sites/archives/{id}/restore-preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		role, _, e := a.Store.appUserRole(u.ID)
		if e != nil || role != "admin" {
			fail(w, 403, "只有管理员可以核对归档恢复条件")
			return
		}
		if r.URL.RawQuery != "" || !ValidID(r.PathValue("id")) {
			fail(w, 400, "恢复预览身份无效")
			return
		}
		if _, _, e = archivedSiteForRestore(a.Store.DB, r.PathValue("id")); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				fail(w, 404, "已归档网站不存在")
			} else {
				fail(w, 500, e.Error())
			}
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		var plan SiteArchiveRestorePlan
		rootError := a.Executor.Call(ctx, "GET", "/v1/sites/"+r.PathValue("id")+"/archive-restore-plan", nil, &plan)
		out, e := a.Store.SiteArchiveRestorePreview(r.PathValue("id"), &plan, rootError)
		if e != nil {
			fail(w, 409, "归档状态发生变化，请重新核对")
			return
		}
		send(w, 200, out)
	}))
}
