package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/runtimecatalog"
	"reflect"
	"strings"
)

// ArchiveRestoreIntent identifies one private, original Root snapshot. The
// browser supplies only an expected digest and the complete primary domain.
// File/config/binding bytes never enter the Core payload or public response.
type ArchiveRestoreIntent struct {
	Source          string `json:"source"`
	SnapshotSHA     string `json:"snapshot_sha256"`
	SourceJobID     string `json:"source_job_id"`
	SourceAttempt   string `json:"source_attempt_id"`
	PoolActive      bool   `json:"original_pool_active"`
	PoolEnabled     bool   `json:"original_pool_enabled"`
	CertificateSHA  string `json:"certificate_chain_sha256,omitempty"`
	ApacheReleaseID string `json:"apache_release_id,omitempty"`
}

// The privileged executor uses the same wire validation before consulting its
// private original snapshot. This helper does not advertise restore capability.
func ValidSiteArchiveRestoreRequest(in ApplyRequest) bool {
	return validArchiveRestoreRequest(in)
}

func validArchiveRestoreRequest(in ApplyRequest) bool {
	v := in.ArchiveRestore
	if in.Operation != "restore_archive" || v == nil || !ValidID(in.Site.ID) || !ValidID(in.JobID) || !ValidID(in.AttemptID) || in.ExpectedConfigSHA != "" || len(in.Sites) > 1024 || in.Site.Settings.WebServer != "apache" && len(in.Sites) != 0 {
		return false
	}
	if v.Source != "manifest" && v.Source != "legacy_transaction" || !siteApplyACKDigestPattern.MatchString(v.SnapshotSHA) || !ValidID(v.SourceJobID) || !ValidID(v.SourceAttempt) || v.SourceJobID == in.JobID || v.SourceAttempt == in.AttemptID {
		return false
	}
	if in.Site.Status != "running" && in.Site.Status != "stopped" || in.Enabled != (in.Site.Status == "running") || in.Site.Settings.WebServer != "nginx" && in.Site.Settings.WebServer != "apache" || in.Site.Settings.Mode != "files" || in.Site.RuntimeInstanceID != PHPInstanceID(in.Site) {
		return false
	}
	if in.Site.Settings.WebServer == "apache" {
		if r, ok := runtimecatalog.Find(v.ApacheReleaseID); !ok || r.Family != "apache" {
			return false
		}
	} else if v.ApacheReleaseID != "" {
		return false
	}
	ids, domains := map[string]bool{}, map[string]bool{}
	for _, site := range append(append([]Site{}, in.Sites...), in.Site) {
		if ids[site.ID] {
			return false
		}
		ids[site.ID] = true
		if ValidateSite(site.Name, site.Slug) != nil || !ValidID(site.ID) || !ValidDomain(site.Domain) || site.Status != "running" && site.Status != "stopped" || ValidateSiteSettings(site.Settings, site.Domain, site.PHPVersionID) != nil {
			return false
		}
		for _, domain := range append([]string{site.Domain}, site.Settings.Domains...) {
			key := strings.ToLower(domain)
			if domains[key] {
				return false
			}
			domains[key] = true
		}
	}
	if ValidateSite(in.Site.Name, in.Site.Slug) != nil || !ValidDomain(in.Site.Domain) || ValidateSiteSettings(in.Site.Settings, in.Site.Domain, in.Site.PHPVersionID) != nil || in.Site.SettingsRevision < 0 {
		return false
	}
	if in.Site.PHPVersionID == "" && (v.PoolActive || v.PoolEnabled) || in.Site.Settings.TLS == nil && v.CertificateSHA != "" || in.Site.Settings.TLS != nil && !siteApplyACKDigestPattern.MatchString(v.CertificateSHA) {
		return false
	}
	if in.Site.PHPVersionID != "" {
		if r, found := runtimecatalog.Find(in.Site.PHPVersionID); !found || r.Family != "php" {
			return false
		}
	}
	return true
}

func siteApplyKindMatches(in ApplyRequest, kind string) bool {
	if in.Operation == "restore_archive" {
		return kind == "restore_archive" && validArchiveRestoreRequest(in)
	}
	return in.ArchiveRestore == nil && (in.Operation == "" && kind != "archive_site" && kind != "restore_archive" || in.Operation == "archive" && kind == "archive_site")
}

func archiveRestoreIdempotentJob(q archiveRowReader, id, digest, confirmDomain, key string) (string, error) {
	var oldID, oldSite, oldKind, oldPayload string
	err := q.QueryRow(`SELECT id,site_id,kind,payload FROM jobs WHERE idempotency_key=?`, key).Scan(&oldID, &oldSite, &oldKind, &oldPayload)
	if err != nil {
		return "", err
	}
	var p JobPayload
	var values map[string]json.RawMessage
	var in ApplyRequest
	if json.Unmarshal([]byte(oldPayload), &p) == nil && json.Unmarshal([]byte(oldPayload), &values) == nil && json.Unmarshal(values[siteApplyPayloadKey], &in) == nil && oldSite == id && oldKind == "restore_archive" && in.JobID == oldID && in.Site.ID == id && validArchiveRestoreRequest(in) && in.ArchiveRestore.SnapshotSHA == digest && in.Site.Domain == confirmDomain && p.ArchiveDomain == confirmDomain {
		return oldID, nil
	}
	return "", errors.New("幂等键已被不同或损坏的请求使用")
}

// Root capability gates new reservations. Replays of the same committed job
// remain inspectable after its original archive source has been consumed.
func (s *Store) queueSiteArchiveRestore(id, digest, confirmDomain, key, actor string, plan SiteArchiveRestorePlan) (string, error) {
	if !ValidID(id) || !siteApplyACKDigestPattern.MatchString(digest) || !ValidDomain(confirmDomain) || key == "" || len(key) > 128 {
		return "", errors.New("恢复网站、原快照摘要、完整主域名或幂等键无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	oldID, err := archiveRestoreIdempotentJob(tx, id, digest, confirmDomain, key)
	if err == nil {
		return oldID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	// Recheck all current Core predicates in the same transaction that claims
	// the slug, primary/alias domains, original PHP binding and frozen attempt.
	out, err := siteArchiveRestorePreviewTx(tx, id, &plan, nil)
	if err != nil {
		return "", err
	}
	if !plan.Support {
		return "", errors.New("服务器端正常归档恢复尚未开放")
	}
	if !out.PrerequisitesMet || plan.Evidence.SnapshotSHA != digest || plan.Site.Domain != confirmDomain {
		return "", errors.New("归档资料或恢复条件已变化，请重新核对")
	}
	jobID, now := ID(), Now()
	in := ApplyRequest{Operation: "restore_archive", AttemptID: ID(), Site: plan.Site, Enabled: plan.Evidence.OriginalEnabled, JobID: jobID, ArchiveRestore: &ArchiveRestoreIntent{Source: plan.Evidence.Source, SnapshotSHA: digest, SourceJobID: plan.Evidence.JobID, SourceAttempt: plan.Evidence.AttemptID, PoolActive: plan.PoolActive, PoolEnabled: plan.PoolEnabled, CertificateSHA: plan.CertificateSHA}}
	in.Site.Settings = DefaultSiteSettings(in.Site.Settings)
	if in.Site.Settings.WebServer == "apache" {
		in.ArchiveRestore.ApacheReleaseID = plan.ApacheReleaseID
		in.Sites, err = freezeArchiveApachePeers(tx, jobID, id, false)
		if err != nil {
			return "", err
		}
	}
	if !validArchiveRestoreRequest(in) {
		return "", errors.New("原始归档恢复请求身份或运行意图无效")
	}
	base, _ := json.Marshal(JobPayload{ArchiveDomain: confirmDomain, ReleaseID: in.Site.PHPVersionID, PreviousStatus: "archived"})
	var values map[string]json.RawMessage
	_ = json.Unmarshal(base, &values)
	values[siteApplyPayloadKey], _ = json.Marshal(in)
	raw, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	if _, err = tx.Exec(`INSERT INTO jobs(id,site_id,kind,state,idempotency_key,created_at,updated_at,payload) VALUES(?,?,'restore_archive','queued',?,?,?,?)`, jobID, id, key, now, now, string(raw)); err != nil {
		return "", errors.New("网站已有执行中的任务，未预留任何恢复资源")
	}
	result, err := tx.Exec(`UPDATE sites SET slug=?,domain=?,php_version_id=?,runtime_instance_id=?,status='restoring',updated_at=? WHERE id=? AND status='archived'`, in.Site.Slug, confirmDomain, in.Site.PHPVersionID, in.Site.RuntimeInstanceID, now, id)
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return "", errors.New("网站归档状态已变化")
	}
	for _, domain := range append([]string{confirmDomain}, in.Site.Settings.Domains...) {
		if _, err = tx.Exec(`INSERT INTO site_domains(domain,site_id,source_job) VALUES(?,?,?)`, domain, id, jobID); err != nil {
			return "", fmt.Errorf("域名 %s 已被绑定或预留，整个恢复请求已撤销", domain)
		}
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'site.restore_archive',?,'queued',?)`, actor, id, now); err != nil {
		return "", err
	}
	return jobID, tx.Commit()
}

func checkedArchiveRestoreReservation(tx *sql.Tx, j Job) (ApplyRequest, error) {
	return checkedArchiveRestoreReservationState(tx, j, "running")
}

func checkedArchiveRestoreReservationState(tx *sql.Tx, j Job, expectedState string) (ApplyRequest, error) {
	var in ApplyRequest
	var payload, state, kind, siteID string
	if err := tx.QueryRow(`SELECT payload,state,kind,site_id FROM jobs WHERE id=?`, j.ID).Scan(&payload, &state, &kind, &siteID); err != nil {
		return in, err
	}
	if state != expectedState || kind != "restore_archive" || j.Kind != kind || j.SiteID != siteID || payload != j.Payload {
		return in, errors.New("原恢复任务状态或冻结请求已变化")
	}
	var values map[string]json.RawMessage
	if json.Unmarshal([]byte(payload), &values) != nil || json.Unmarshal(values[siteApplyPayloadKey], &in) != nil || !validArchiveRestoreRequest(in) || in.JobID != j.ID || in.Site.ID != siteID {
		return in, errors.New("原恢复请求损坏，保留归档及域名保护")
	}
	var raw, slug, domain, php, runtime, name, created, currentState string
	var revision int64
	if err := tx.QueryRow(`SELECT s.name,s.created_at,s.settings_json,s.settings_revision,s.slug,s.domain,s.php_version_id,s.runtime_instance_id,s.status FROM sites s JOIN site_archives a ON a.site_id=s.id WHERE s.id=? AND a.original_slug=? AND a.original_domain=? AND a.php_version_id=? AND a.runtime_instance_id=?`, siteID, in.Site.Slug, in.Site.Domain, in.Site.PHPVersionID, in.Site.RuntimeInstanceID).Scan(&name, &created, &raw, &revision, &slug, &domain, &php, &runtime, &currentState); err != nil {
		return in, errors.New("原网站归档身份或预留已变化")
	}
	var settings SiteSettings
	if json.Unmarshal([]byte(raw), &settings) != nil || !reflect.DeepEqual(DefaultSiteSettings(settings), in.Site.Settings) || name != in.Site.Name || created != in.Site.CreatedAt || revision != in.Site.SettingsRevision || slug != in.Site.Slug || domain != in.Site.Domain || php != in.Site.PHPVersionID || runtime != in.Site.RuntimeInstanceID || currentState != "restoring" && currentState != "needs_attention" {
		return in, errors.New("原网站设置或恢复预留已变化")
	}
	rows, err := tx.Query(`SELECT domain,source_job FROM site_domains WHERE site_id=?`, siteID)
	if err != nil {
		return in, err
	}
	want := map[string]bool{in.Site.Domain: true}
	for _, d := range in.Site.Settings.Domains {
		want[d] = true
	}
	for rows.Next() {
		var domain, source string
		if err = rows.Scan(&domain, &source); err != nil {
			rows.Close()
			return in, err
		}
		if !want[domain] || source != j.ID {
			rows.Close()
			return in, errors.New("恢复域名预留归属无效")
		}
		delete(want, domain)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return in, err
	}
	if len(want) != 0 {
		return in, errors.New("恢复域名预留不完整")
	}
	return in, nil
}

// The same transaction commits Core identity, job terminal state and M164 ACK.
// An unproven result never releases reservations or deletes archive metadata.
func finishArchiveRestoreReservation(tx *sql.Tx, j Job, status, detail string, receipt *SiteApplyOperation) error {
	in, err := checkedArchiveRestoreReservation(tx, j)
	if err != nil {
		return err
	}
	if status == "needs_attention" && detail != "" {
		return nil
	}
	if receipt == nil || receipt.Result.Status != status {
		return errors.New("恢复结果缺少可确认的服务器回执")
	}
	if detail == "" && receipt.State == "succeeded" && receipt.Error == "" && status == in.Site.Status {
		if _, err = tx.Exec(`UPDATE site_domains SET source_job='' WHERE site_id=? AND source_job=?`, j.SiteID, j.ID); err != nil {
			return err
		}
		result, err := tx.Exec(`DELETE FROM site_archives WHERE site_id=?`, j.SiteID)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return errors.New("归档记录已变化，不能提交恢复结果")
		}
		return nil
	}
	if detail != "" && receipt.State == "failed" && receipt.Error != "" && receipt.Result.Restored && status == "archived" {
		if _, err = tx.Exec(`DELETE FROM site_domains WHERE site_id=? AND source_job=?`, j.SiteID, j.ID); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE sites SET slug=?,domain=?,php_version_id='',runtime_instance_id='static' WHERE id=?`, "archived-"+j.SiteID[:23], "archived-"+j.SiteID+".invalid", j.SiteID)
		return err
	}
	return errors.New("恢复终态尚未证实，保留原恢复资料及资源预留")
}
