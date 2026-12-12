package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"local/panel/internal/runtimecatalog"
	"strings"
)

type sitePHPBinding struct {
	ReleaseID        string `json:"release_id"`
	SettingsRevision int64  `json:"settings_revision"`
}

func (b sitePHPBinding) matches(release string, revision int64) bool {
	return b.ReleaseID == release && b.SettingsRevision == revision
}

const stalePHPBinding = "站点环境已更新，请关闭后重新打开"

type JobPayload struct {
	Creation             *siteCreationIdentity `json:"creation,omitempty"`
	ExpectedPHPBinding   *sitePHPBinding       `json:"expected_php_binding,omitempty"`
	Analytics            *AnalyticsConfig      `json:"analytics,omitempty"`
	ArchiveDomain        string                `json:"archive_domain,omitempty"`
	SiteBackup           *SiteBackup           `json:"site_backup,omitempty"`
	SiteRestore          *SiteRestoreRequest   `json:"site_restore_request,omitempty"`
	Settings             *SiteSettings         `json:"settings,omitempty"`
	ExpectedRevision     int64                 `json:"expected_revision,omitempty"`
	ExpectedConfigSHA    string                `json:"expected_config_sha,omitempty"`
	ReleaseID            string                `json:"release_id"`
	PreviousStatus       string                `json:"previous_status,omitempty"`
	AppProjectID         string                `json:"app_project_id,omitempty"`
	AppHostPort          int                   `json:"app_host_port,omitempty"`
	PhpMyAdminMove       *PhpMyAdminPortalMove `json:"phpmyadmin_move,omitempty"`
	ExpectedCandidateSHA string                `json:"expected_candidate_sha,omitempty"`
}

// This migration is additive: original sites and jobs remain in place.
func (s *Store) migrate() error {
	var n int
	if e := s.DB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=2`).Scan(&n); e != nil {
		return e
	}
	if n > 0 {
		return nil
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = tx.Exec(`
 ALTER TABLE sites ADD COLUMN php_version_id TEXT NOT NULL DEFAULT '';
 ALTER TABLE jobs ADD COLUMN payload TEXT NOT NULL DEFAULT '{}';
 CREATE TABLE runtime_jobs(id TEXT PRIMARY KEY, target_id TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', steps TEXT NOT NULL DEFAULT '[]', idempotency_key TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
 CREATE UNIQUE INDEX one_active_runtime_job ON runtime_jobs(target_id) WHERE state IN ('queued','running');
 INSERT INTO schema_migrations VALUES(2,strftime('%Y-%m-%dT%H:%M:%SZ','now'));
 `)
	if e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) RuntimeInstalled(id string) bool {
	var n int
	_ = s.DB.QueryRow(`SELECT count(*) FROM runtime_installations i WHERE id=? AND status='installed' AND NOT EXISTS(SELECT 1 FROM runtime_jobs j WHERE j.target_id=i.id AND j.kind IN ('retire_runtime','restore_runtime') AND j.state IN ('queued','running','needs_attention'))`, id).Scan(&n)
	return n == 1
}
func (s *Store) RecordInstallation(r runtimecatalog.Release, arch string) error {
	return s.recordInstallation(r, arch, true)
}
func (s *Store) RecordObservedInstallation(r runtimecatalog.Release, arch string) error {
	return s.recordInstallation(r, arch, false)
}
func (s *Store) recordInstallation(r runtimecatalog.Release, arch string, committed bool) error {
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = recordRuntimeInstallation(tx, r, arch, committed); e != nil {
		return e
	}
	return tx.Commit()
}

func recordRuntimeInstallation(tx *sql.Tx, r runtimecatalog.Release, arch string, committed bool) error {
	verification := "sha256:" + r.SHA256
	if r.Family == "docker" {
		platform := runtimecatalog.HostPlatform()
		spec, ok := runtimecatalog.DockerSpecOn(platform)
		if !committed {
			spec, ok = runtimecatalog.DockerObservedSpecOn(platform, r.ID)
		}
		if !ok || !runtimecatalog.DockerAvailableOn(platform) || spec.ReleaseID != r.ID {
			return errors.New("当前系统尚未适配此 Docker 固定包")
		}
		verification = "debian-package:" + strings.Join(spec.Packages, ";")
	}
	_, e := tx.Exec(`INSERT INTO runtime_versions(id,family,version,channel,source_url,verification) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET verification=excluded.verification`, r.ID, r.Family, r.Version, r.Channel, r.URL, verification)
	if e != nil {
		return e
	}
	_, e = tx.Exec(`INSERT INTO runtime_installations(id,version_id,binary_path,architecture,detected_at) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET detected_at=excluded.detected_at,status=CASE WHEN ? THEN 'installed' ELSE runtime_installations.status END`, r.ID, r.ID, r.CLI(), arch, Now(), committed)
	return e
}
func (s *Store) QueueInstall(release, key, actor string) (string, error) {
	return s.queueInstallBound(release, key, actor, nil)
}

func (s *Store) queueInstallBound(release, key, actor string, bind func(*sql.Tx, string, bool) error) (string, error) {
	runtimeRelease, ok := runtimecatalog.Find(release)
	if !ok {
		return "", errors.New("该版本尚未支持安装")
	}
	if runtimeRelease.Family == "docker" {
		spec, available := runtimecatalog.DockerSpecOn(runtimecatalog.HostPlatform())
		if !available || !runtimecatalog.DockerAvailableOn(runtimecatalog.HostPlatform()) || spec.ReleaseID != runtimeRelease.ID {
			return "", errors.New("当前 Debian 版本尚未适配此 Docker 固定包")
		}
	}
	if key == "" || len(key) > 128 {
		return "", errors.New("请提供有效的幂等键")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var id, target, kind string
	e = tx.QueryRow(`SELECT id,target_id,kind FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&id, &target, &kind)
	if e == nil {
		if target != release || kind != "install_runtime" {
			return "", errors.New("幂等键已被不同请求使用")
		}
		if bind != nil {
			if e = bind(tx, id, true); e != nil {
				return "", e
			}
		}
		return id, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	var installed int
	if e = tx.QueryRow(`SELECT count(*) FROM runtime_installations WHERE id=? AND status='installed'`, release).Scan(&installed); e != nil {
		return "", e
	}
	if installed == 0 {
		if e = runtimecatalog.RuntimeInstallAdmission(runtimeRelease); e != nil {
			return "", e
		}
	}
	id = ID()
	payload, e := newNativeInstallAttempt("{}", false)
	if e != nil {
		return "", e
	}
	stamp := Now()
	_, e = tx.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at) VALUES(?,?,'install_runtime','queued',?,?,?,?)`, id, release, payload, key, stamp, stamp)
	if e != nil {
		return "", errors.New("该版本已有安装任务")
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'runtime.install',?,'queued',?)`, actor, release, stamp)
	if e != nil {
		return "", e
	}
	if bind != nil {
		if e = bind(tx, id, false); e != nil {
			return "", e
		}
	}
	return id, tx.Commit()
}
func (s *Store) QueuePHP(id, release, actor string) (string, error) {
	return s.queuePHP(id, release, actor, "", nil)
}

func (s *Store) queuePHP(id, release, actor, key string, expected *sitePHPBinding) (string, error) {
	return s.queuePHPRequest(id, release, actor, key, expected, "")
}

func (s *Store) queuePHPRequest(id, release, actor, key string, expected *sitePHPBinding, expectedConfigSHA string) (string, error) {
	if expectedConfigSHA != "" && (len(expectedConfigSHA) != 64 || strings.IndexFunc(expectedConfigSHA, func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') }) >= 0) {
		return "", errors.New("网站配置摘要无效，请重新预览")
	}
	// Clients using the earlier request format did not bind keys to PHP switches.
	if expected == nil {
		key = ""
	}
	if len(key) > 128 {
		return "", errors.New("幂等键无效")
	}
	findOriginal := func(query func(string, ...any) *sql.Row) (string, error) {
		var original, siteID, kind, raw string
		if err := query(`SELECT id,site_id,kind,payload FROM jobs WHERE idempotency_key=?`, key).Scan(&original, &siteID, &kind, &raw); err != nil {
			return "", err
		}
		var payload JobPayload
		if siteID != id || kind != "switch_php" || json.Unmarshal([]byte(raw), &payload) != nil ||
			payload.ReleaseID != release || payload.ExpectedConfigSHA != expectedConfigSHA || payload.ExpectedPHPBinding == nil || *payload.ExpectedPHPBinding != *expected {
			return "", errors.New("幂等键已被不同请求使用")
		}
		return original, nil
	}
	if key != "" {
		if original, err := findOriginal(s.DB.QueryRow); !errors.Is(err, sql.ErrNoRows) {
			return original, err
		}
	}
	site, e := s.Site(id)
	if e != nil {
		return "", errors.New("站点不存在")
	}
	if expected != nil {
		if !expected.matches(site.PHPVersionID, site.SettingsRevision) {
			return "", errors.New(stalePHPBinding)
		}
		if release == site.PHPVersionID {
			return "", errors.New("请选择与当前环境不同的目标")
		}
	}
	if release != "" {
		if r, ok := runtimecatalog.Find(release); !ok || r.Family != "php" || !s.RuntimeInstalled(release) {
			return "", errors.New("请先安装所选 PHP 精确版本")
		}
	}
	if e = ValidateSiteSettings(site.Settings, site.Domain, release); e != nil {
		return "", e
	}
	if e = s.validatePHPExtensions(release, site.Settings.PHP); e != nil {
		return "", e
	}
	if e = s.validateSiteCertificate(site.Domain, site.Settings); e != nil {
		return "", e
	}
	if site.Status != "running" && site.Status != "stopped" {
		return "", errors.New("请先处理该站点已有异常或创建任务")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	jobID := ID()
	if key != "" {
		if original, err := findOriginal(tx.QueryRow); !errors.Is(err, sql.ErrNoRows) {
			return original, err
		}
	}
	p, _ := json.Marshal(JobPayload{ReleaseID: release, PreviousStatus: site.Status, ExpectedPHPBinding: expected, ExpectedConfigSHA: expectedConfigSHA})
	result, e := tx.Exec(`INSERT INTO jobs(id,site_id,payload,kind,state,idempotency_key,created_at,updated_at)
        SELECT ?,id,?,'switch_php','queued',NULLIF(?,''),?,? FROM sites
        WHERE id=? AND status=? AND php_version_id=? AND settings_revision=?
        AND NOT EXISTS(SELECT 1 FROM site_archives WHERE site_id=sites.id)`,
		jobID, string(p), key, Now(), Now(), id, site.Status, site.PHPVersionID, site.SettingsRevision)
	if e != nil {
		return "", errors.New("站点已有任务或所选 PHP 版本不再可用")
	}
	n, e := result.RowsAffected()
	if e != nil {
		return "", e
	}
	if n != 1 {
		return "", errors.New(stalePHPBinding)
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'site.php.switch',?,'queued',?)`, actor, site.Domain+" -> "+release, Now())
	if e != nil {
		return "", e
	}
	return jobID, tx.Commit()
}
func (s *Store) UpdateRuntimeSteps(id string, steps []Step) error {
	b, e := json.Marshal(steps)
	if e != nil {
		return e
	}
	_, e = s.DB.Exec(`UPDATE runtime_jobs SET steps=?,updated_at=? WHERE id=?`, string(b), Now(), id)
	return e
}
func (s *Store) FinishRuntime(j Job, detail string, steps []Step) error {
	return s.finishRuntime(j, detail, steps, false)
}
func (s *Store) finishRuntime(j Job, detail string, steps []Step, uncertain bool) error {
	state := "succeeded"
	if detail != "" {
		state = "failed"
	}
	if uncertain {
		state = "needs_attention"
	}
	b, _ := json.Marshal(steps)
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if j.Kind == "waf_engine_build" || j.Kind == "apache_body_build" || j.Kind == "analytics_html_build" || j.Kind == "network_ids_rulefeed_install" || j.Kind == "statistics_geodata" || j.Kind == "waf_country_data" {
		target := "nginx-waf"
		if j.Kind == "apache_body_build" {
			target = "apache-waf"
		}
		if j.Kind == "analytics_html_build" {
			target = "website-analytics"
		}
		if j.Kind == "network_ids_rulefeed_install" {
			target = "network-threat-detection"
		}
		if j.Kind == "statistics_geodata" {
			target = "website-statistics-v2"
		}
		var current string
		if err := tx.QueryRow(`SELECT state FROM runtime_jobs WHERE id=? AND target_id=? AND kind=?`, j.ID, target, j.Kind).Scan(&current); err != nil {
			return err
		}
		if current != "queued" && current != "running" {
			// An observer may return after administrator cancellation. Preserve
			// that terminal evidence instead of replacing it with a late reply.
			return tx.Commit()
		}
	}
	if j.Kind == "switch_apache" {
		var state, target, payload string
		if tx.QueryRow(`SELECT state,target_id,payload FROM runtime_jobs WHERE id=? AND kind='switch_apache'`, j.ID).Scan(&state, &target, &payload) != nil || target != j.TargetID || payload != j.Payload {
			return errors.New("Apache 原任务回执身份已变化，未覆盖")
		}
		if state != "running" && state != "needs_attention" {
			return tx.Commit()
		}
	}
	if loadBalanceStreamInstallJobSelected(j) {
		var state, target, kind, original string
		if tx.QueryRow(`SELECT state,target_id,kind,payload FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state, &target, &kind, &original) != nil || target != j.TargetID || kind != j.Kind || original != j.Payload {
			return errLoadBalanceStreamInstallAuthority
		}
		if state != "queued" && state != "running" {
			return tx.Commit()
		}
	}
	stamp := Now()
	if intrusionJournalJob(j.TargetID, j.Kind) {
		changed, err := intrusionJobCompletion(tx, j, state, detail, b)
		if err != nil || !changed {
			return err
		}
	} else if _, e = tx.Exec(`UPDATE runtime_jobs SET state=?,error=?,steps=?,updated_at=? WHERE id=?`, state, detail, string(b), stamp, j.ID); e != nil {
		return e
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor',?,?,?,?)`, j.Kind, j.TargetID, state, stamp)
	if e != nil {
		return e
	}
	if detail == "" {
		if j.Kind == "software_uninstall" && j.TargetID == "website-analytics" {
			if _, e = tx.Exec(`UPDATE analytics_config SET enabled=0,revision=revision+1 WHERE enabled=1`); e != nil {
				return e
			}
		}
		if e = finishRuntimeLifecycle(tx, j); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (s *Store) NextRuntimeJob() (Job, error) {
	return s.nextRuntimeJob("")
}

func (s *Store) nextRuntimeInstallJob() (Job, error) {
	return s.nextRuntimeJob(" AND (kind IN ('install_runtime','install_php_extension','waf_engine_build','apache_body_build','analytics_html_build','network_ids_rulefeed_install','statistics_geodata','waf_country_data') OR (kind='software_install' AND target_id IN ('pure-ftpd','pm2-manager','nfs-manager')) OR " + pm2RootVendorInstallQueuePredicate + ")")
}

func (s *Store) nextRuntimeControlJob() (Job, error) {
	return s.nextRuntimeJob(" AND NOT (kind IN ('install_runtime','install_php_extension','waf_engine_build','apache_body_build','analytics_html_build','network_ids_rulefeed_install','statistics_geodata','waf_country_data') OR (kind='software_install' AND target_id IN ('pure-ftpd','pm2-manager','nfs-manager')) OR " + pm2RootVendorInstallQueuePredicate + ")")
}

// The predicates above are fixed internal SQL, never request parameters.
func (s *Store) nextRuntimeJob(predicate string) (Job, error) {
	var j Job
	e := s.DB.QueryRow(`SELECT id,target_id,kind,payload FROM runtime_jobs WHERE state='queued'`+predicate+` ORDER BY created_at,rowid LIMIT 1`).Scan(&j.ID, &j.TargetID, &j.Kind, &j.Payload)
	if e != nil {
		return j, e
	}
	r, e := s.DB.Exec(`UPDATE runtime_jobs SET state='running',updated_at=? WHERE id=? AND state='queued'`, Now(), j.ID)
	if e != nil {
		return j, e
	}
	n, _ := r.RowsAffected()
	if n != 1 {
		return j, errors.New("任务已被领取")
	}
	return j, nil
}

// The worker's native install and update keep the original signed job as
// evidence. Treat either the grant or the original version as non-replayable.
const runtimeLoadBalanceReplayBlocked = `
r.target_id='load-balance' AND r.kind IN ('software_install','software_update') AND (
  EXISTS (SELECT 1 FROM load_balance_stream_install_requests g WHERE g.job_id=r.id) OR
  CASE WHEN json_valid(r.payload) THEN json_extract(r.payload,'$.version') ELSE '' END='1.9.0'
)`

func (s *Store) RetryRuntime(id, actor string) error {
	tx, e := s.DB.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var blocked bool
	if err := tx.QueryRow(`SELECT CASE WHEN `+runtimeLoadBalanceReplayBlocked+` THEN 1 ELSE 0 END FROM runtime_jobs r WHERE r.id=?`, id).Scan(&blocked); err != nil {
		return errors.New("原任务不能核实，未重新排队")
	}
	if blocked {
		return errors.New("TCP/UDP 原始安装记录不可重放或覆盖；请读取原结果")
	}
	var kind, target, payload string
	if e = tx.QueryRow(`SELECT kind,target_id,payload FROM runtime_jobs WHERE id=? AND kind!='waf_engine_build' AND state IN ('failed','needs_attention')`, id).Scan(&kind, &target, &payload); e != nil {
		return errors.New("任务不存在或当前状态不能重试")
	}
	if kind == "switch_apache" {
		return errors.New("Apache 原切换请求不可重放；请读取原结果")
	}
	if kind == "apache_body_build" || kind == "analytics_html_build" || kind == "network_ids_rulefeed_install" || kind == "statistics_geodata" || kind == "waf_country_data" {
		return errors.New("原始构建或数据任务证据不可覆盖；请创建新任务并保留原失败记录")
	}
	if kind == "software_update" && target == "nginx-waf" && sharedWAFUpdatePayload(payload) {
		if !sameSharedWAFQueueIntent(payload) {
			return errors.New("WAF 原任务意图或尝试不可核实，未覆盖")
		}
		var history, detail string
		if e = tx.QueryRow(`SELECT steps,error FROM runtime_jobs WHERE id=?`, id).Scan(&history, &detail); e != nil {
			return e
		}
		var steps []Step
		if history != "" && json.Unmarshal([]byte(history), &steps) != nil {
			return errors.New("WAF 原尝试步骤不可解析，未清除失败")
		}
		a, err := readNativeInstallAttempt(payload)
		if err != nil {
			return err
		}
		steps = append(steps, Step{Time: Now(), Message: "保留上一次 WAF 尝试 " + a.ID + " 的终态：" + detail})
		raw, err := json.Marshal(steps)
		if err != nil {
			return err
		}
		if _, e = tx.Exec(`UPDATE runtime_jobs SET steps=? WHERE id=?`, string(raw), id); e != nil {
			return e
		}
	}
	if kind == "install_runtime" || kind == "install_php_extension" {
		if kind == "install_runtime" {
			if release, found := runtimecatalog.Find(target); found {
				var installed int
				if e = tx.QueryRow(`SELECT count(*) FROM runtime_installations WHERE id=? AND status='installed'`, target).Scan(&installed); e != nil {
					return e
				}
				if installed == 0 {
					if e = runtimecatalog.RuntimeInstallAdmission(release); e != nil {
						return e
					}
				}
			}
		}
		attempt, err := readNativeInstallAttempt(payload)
		if err != nil {
			return err
		}
		var bound, grants int
		if e = tx.QueryRow(`SELECT (SELECT count(*) FROM app_registry_install_requests WHERE job_id=?)+(SELECT count(*) FROM app_registry_update_requests WHERE job_id=?),(SELECT count(*) FROM runtime_native_retry_grants WHERE job_id=?)`, id, id, id).Scan(&bound, &grants); e != nil {
			return e
		}
		if attempt.ID == "" || bound > 0 || grants > 0 {
			// Signed requests retain their exact original payload and digest.
			// A separately committed one-shot grant owns a durable Root attempt.
			stamp := Now()
			if _, e = tx.Exec(`INSERT INTO runtime_native_retry_grants(job_id,actor,granted_at,consumed_at) VALUES(?,?,?,NULL) ON CONFLICT(job_id) DO UPDATE SET actor=excluded.actor,granted_at=excluded.granted_at,consumed_at=NULL`, id, actor, stamp); e != nil {
				return e
			}
			if _, e = tx.Exec(`INSERT INTO runtime_native_retry_attempts(job_id,granted_at,attempt_id,payload_sha256) VALUES(?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET granted_at=excluded.granted_at,attempt_id=excluded.attempt_id,payload_sha256=excluded.payload_sha256`, id, stamp, ID(), Hash(payload)); e != nil {
				return e
			}
		} else {
			// Earlier direct queues already bind attempts inside their payload.
			payload, e = newNativeInstallAttempt(payload, true)
			if e != nil {
				return e
			}
		}
	} else if kind == "software_update" && target == "nginx-waf" && sharedWAFUpdatePayload(payload) {
		payload, e = newNativeInstallAttempt(payload, true)
		if e != nil {
			return e
		}
	}
	if intrusionRecoveryJob(target, kind) {
		original, err := parseIntrusionRecoveryPayload(payload)
		if err != nil {
			return err
		}
		// This explicit retry permits one send only if Root still reports the
		// original pending plan. The ordinary restart path never rearms it.
		var dispatchDigest sql.NullString
		var actorBound bool
		if err = tx.QueryRow(`SELECT (SELECT payload_sha256 FROM intrusion_dispatch_states WHERE job_id=?),
EXISTS(SELECT 1 FROM intrusion_requests WHERE job_id=?)`, id, id).Scan(&dispatchDigest, &actorBound); err != nil {
			return err
		}
		if dispatchDigest.Valid {
			if dispatchDigest.String != Hash(payload) || original.IntrusionDispatch != "" {
				return errors.New("防入侵原恢复请求与独立派发记录不一致")
			}
			result, err := tx.Exec(`UPDATE intrusion_dispatch_states SET state='prepared' WHERE job_id=? AND state IN ('prepared','sent')`, id)
			if err != nil {
				return err
			}
			if changed, err := result.RowsAffected(); err != nil || changed != 1 {
				return errors.New("防入侵独立派发记录无法核对")
			}
		} else {
			if actorBound {
				return errors.New("防入侵原恢复请求缺少独立派发记录")
			}
			original.IntrusionDispatch = "prepared"
			raw, err := json.Marshal(original)
			if err != nil {
				return err
			}
			payload = string(raw)
		}
	}
	if kind == "install_runtime" {
		if e = restoreRuntimeRegistryInstallPending(tx, id); e != nil {
			return e
		}
	}
	if e = signedSecurityRetry(tx, kind, target, payload, id); e != nil {
		return e
	}
	// A retry keeps the public job identity and gets one durable native attempt.
	// Root must preserve its old receipt before accepting that new identity.
	r, e := tx.Exec(`UPDATE runtime_jobs SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND kind!='waf_engine_build' AND state IN ('failed','needs_attention')`, payload, Now(), id)
	if e != nil {
		return errors.New("该版本已有进行中的任务")
	}
	n, _ := r.RowsAffected()
	if n != 1 {
		return errors.New("任务不存在或当前状态不能重试")
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'job.retry',?,'queued',?)`, actor, id, Now())
	if e != nil {
		return e
	}
	return tx.Commit()
}

func bindPHP(tx *sql.Tx, siteID, release string) error {
	instance := "static"
	if release != "" {
		if r, ok := runtimecatalog.Find(release); !ok || r.Family != "php" {
			return errors.New("无效版本")
		}
		var raw string
		if e := tx.QueryRow(`SELECT settings_json FROM sites WHERE id=?`, siteID).Scan(&raw); e != nil {
			return e
		}
		var settings SiteSettings
		if e := json.Unmarshal([]byte(raw), &settings); e != nil {
			return e
		}
		instance = PHPInstanceID(Site{ID: siteID, PHPVersionID: release, Settings: settings})
		_, e := tx.Exec(`INSERT INTO runtime_instances(id,installation_id,family,name,service_name,socket_path,data_dir,config_path) VALUES(?,?,'php',?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, instance, release, instance, "panel-php@"+instance+".service", "/run/panel-php-"+instance+"/fpm.sock", "/srv/panel/sites/"+siteID, "/etc/panel/php-sites/"+instance+"/fpm.conf")
		if e != nil {
			return e
		}
	}
	_, e := tx.Exec(`UPDATE sites SET php_version_id=?,runtime_instance_id=? WHERE id=?`, release, instance, siteID)
	return e
}

func (s *Store) QueueNginx(release, key, actor string) (string, error) {
	if release != "nginx-system" {
		r, ok := runtimecatalog.Find(release)
		if !ok || r.Family != "nginx" {
			return "", errors.New("请选择 Nginx 版本")
		}
	}
	if !s.RuntimeInstalled(release) {
		return "", errors.New("请先安装目标 Nginx 版本")
	}
	if key == "" || len(key) > 128 {
		return "", errors.New("请提供有效幂等键")
	}
	tx, e := s.DB.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var existing, target, kind string
	e = tx.QueryRow(`SELECT id,target_id,kind FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&existing, &target, &kind)
	if e == nil {
		if target != release || kind != "switch_nginx" {
			return "", errors.New("幂等键已用于其他请求")
		}
		return existing, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	var n int
	if e = tx.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE kind IN ('switch_nginx','control_nginx') AND state IN ('queued','running')`).Scan(&n); e != nil {
		return "", e
	}
	if n > 0 {
		return "", errors.New("已有 Nginx 入口切换任务")
	}
	id := ID()
	_, e = tx.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,'switch_nginx','queued',?,?,?)`, id, release, key, Now(), Now())
	if e != nil {
		return "", errors.New("该版本已有进行中的任务")
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'nginx.switch',?,'queued',?)`, actor, release, Now())
	if e != nil {
		return "", e
	}
	return id, tx.Commit()
}
func (s *Store) RecordNginxActive(id string) error {
	if !s.RuntimeInstalled(id) {
		return errors.New("当前 Nginx 安装记录不存在")
	}
	_, e := s.DB.Exec(`UPDATE runtime_instances SET installation_id=? WHERE id='nginx-ingress'`, id)
	return e
}

func (s *Store) QueuePHPWithConfig(id, release, actor, expectedConfigSHA string) (string, error) {
	return s.queuePHPRequest(id, release, actor, "", nil, expectedConfigSHA)
}
