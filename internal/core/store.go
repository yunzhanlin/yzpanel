package core

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Site struct {
	Settings          SiteSettings `json:"settings"`
	SettingsRevision  int64        `json:"settings_revision"`
	PHPVersionID      string       `json:"php_version_id"`
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	Domain            string       `json:"domain"`
	Slug              string       `json:"slug"`
	Status            string       `json:"status"`
	CreatedAt         string       `json:"created_at"`
	UpdatedAt         string       `json:"updated_at"`
	RuntimeInstanceID string       `json:"runtime_instance_id"`
}
type Step struct {
	Time    string `json:"time"`
	Message string `json:"message"`
}
type Job struct {
	TargetID             string `json:"target_id"`
	Payload              string `json:"-"`
	RecoveryRequested    bool   `json:"recovery_requested,omitempty"`
	WholeInstanceRestore bool   `json:"whole_instance_restore,omitempty"`
	DatabaseName         string `json:"database_name,omitempty"`
	BackupBytes          *int64 `json:"backup_bytes,omitempty"`
	ID                   string `json:"id"`
	SiteID               string `json:"site_id"`
	SiteName             string `json:"site_name"`
	Kind                 string `json:"kind"`
	State                string `json:"state"`
	Error                string `json:"error"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
	Steps                []Step `json:"steps"`
	RetryBlocked         bool   `json:"retry_blocked,omitempty"`
}
type Store struct {
	notificationMu            sync.Mutex
	notificationMailMu        sync.Mutex
	backupCollectionMu        sync.Mutex
	recoveryExportMu          sync.Mutex
	databaseRestoreRecoveryMu sync.Mutex
	DB                        *sql.DB
	encryptionKey             []byte
	webhookLoopback           webhookLoopbackAllowlist
}

var slugPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func ValidID(s string) bool { return idPattern.MatchString(s) }
func ValidateSite(name, slug string) error {
	if len([]rune(strings.TrimSpace(name))) < 1 || len([]rune(name)) > 60 {
		return errors.New("站点名称应为 1–60 个字符")
	}
	if !slugPattern.MatchString(slug) {
		return errors.New("站点标识需为 3–32 位小写字母、数字或连字符，以字母开头")
	}
	return nil
}
func ID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func Token() string        { return ID() + ID() }
func Hash(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func Now() string          { return time.Now().UTC().Format(time.RFC3339) }
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = prepareOutboundNotificationNamespace(db); err != nil {
		db.Close()
		return nil, err
	}
	_, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
 CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS docker_registries(id TEXT PRIMARY KEY,host TEXT NOT NULL,username TEXT NOT NULL,revision TEXT NOT NULL,secret BLOB NOT NULL,UNIQUE(host,username));
 CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash BLOB NOT NULL, created_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS runtime_versions(id TEXT PRIMARY KEY, family TEXT NOT NULL, version TEXT NOT NULL, channel TEXT NOT NULL, source_url TEXT NOT NULL, verification TEXT NOT NULL, UNIQUE(family,version));
 CREATE TABLE IF NOT EXISTS runtime_installations(id TEXT PRIMARY KEY, version_id TEXT NOT NULL REFERENCES runtime_versions(id), binary_path TEXT NOT NULL, architecture TEXT NOT NULL, detected_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS runtime_instances(id TEXT PRIMARY KEY, installation_id TEXT REFERENCES runtime_installations(id), family TEXT NOT NULL, name TEXT NOT NULL, service_name TEXT NOT NULL, port INTEGER, socket_path TEXT, data_dir TEXT, config_path TEXT, UNIQUE(family,name));
 CREATE TABLE IF NOT EXISTS database_instances(id TEXT PRIMARY KEY REFERENCES runtime_instances(id), engine TEXT NOT NULL, credential_ref TEXT);
 CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, domain TEXT NOT NULL UNIQUE, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, runtime_instance_id TEXT NOT NULL DEFAULT 'static');
 CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id), kind TEXT NOT NULL, state TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', steps TEXT NOT NULL DEFAULT '[]', idempotency_key TEXT UNIQUE, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS one_active_site_job ON jobs(site_id) WHERE state IN ('queued','running');
 CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL, created_at TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS audit_logs_actor_id ON audit_logs(actor,id);
 CREATE TABLE IF NOT EXISTS app_registry_receipts(app_id TEXT NOT NULL,scope TEXT NOT NULL,version TEXT NOT NULL,sha256 TEXT NOT NULL,target TEXT NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(app_id,scope));
 CREATE TABLE IF NOT EXISTS app_registry_pending(job_id TEXT PRIMARY KEY,app_id TEXT NOT NULL,scope TEXT NOT NULL,version TEXT NOT NULL,sha256 TEXT NOT NULL,target TEXT NOT NULL,provider TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS disk_host_jobs(id TEXT PRIMARY KEY,actor_id TEXT NOT NULL,request TEXT NOT NULL,idempotency_key TEXT NOT NULL UNIQUE,state TEXT NOT NULL CHECK(state IN ('queued','dispatching','running','cancel_requested','uncertain','complete','partial','canceled','failed')),dispatch_sha256 TEXT NOT NULL DEFAULT '',cancel_state TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,CHECK(length(id)=32 AND length(actor_id)=32 AND length(idempotency_key)=32));
CREATE UNIQUE INDEX IF NOT EXISTS one_active_disk_host_job ON disk_host_jobs((1)) WHERE state IN ('queued','dispatching','running','cancel_requested','uncertain');
CREATE TABLE IF NOT EXISTS disk_host_job_results(job_id TEXT PRIMARY KEY,request_sha256 TEXT NOT NULL,result_sha256 TEXT NOT NULL,result TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('complete','partial','canceled','failed')),created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS disk_host_job_closures(job_id TEXT PRIMARY KEY,request_sha256 TEXT NOT NULL,closure_sha256 TEXT NOT NULL,closure TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('complete','partial','canceled','failed')),operator_id TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS waf_config_backup_archive_pending(actor_id TEXT PRIMARY KEY,resource_id TEXT NOT NULL,sha256 TEXT NOT NULL,created_at TEXT NOT NULL,request_audit_id INTEGER NOT NULL REFERENCES audit_logs(id),CHECK(length(actor_id)=32 AND length(resource_id)=32 AND length(sha256)=64));
CREATE TABLE IF NOT EXISTS statistics_geodata_job_archives(job_id TEXT PRIMARY KEY REFERENCES runtime_jobs(id),sha256 TEXT NOT NULL,actor_id TEXT NOT NULL,created_at TEXT NOT NULL,CHECK(length(job_id)=32 AND length(sha256)=64 AND length(actor_id)=32));
CREATE TABLE IF NOT EXISTS waf_apply_requests(job_id TEXT PRIMARY KEY REFERENCES runtime_jobs(id),actor_id TEXT NOT NULL,app_id TEXT NOT NULL CHECK(app_id IN ('nginx-waf','apache-waf')),kind TEXT NOT NULL CHECK(kind IN ('software_install','software_configure')),idempotency_key TEXT NOT NULL UNIQUE,payload_sha256 TEXT NOT NULL,created_at TEXT NOT NULL,CHECK(length(job_id)=32 AND length(actor_id)=32 AND length(payload_sha256)=64));
CREATE INDEX IF NOT EXISTS waf_apply_requests_actor_app ON waf_apply_requests(actor_id,app_id,job_id);
CREATE TABLE IF NOT EXISTS app_registry_request_closures(idempotency_key TEXT PRIMARY KEY,actor_id TEXT NOT NULL,app_id TEXT NOT NULL,action TEXT NOT NULL CHECK(action IN ('install','update')),version TEXT NOT NULL,sha256 TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runtime_native_retry_grants(job_id TEXT PRIMARY KEY REFERENCES runtime_jobs(id),actor TEXT NOT NULL,granted_at TEXT NOT NULL,consumed_at TEXT);
CREATE TABLE IF NOT EXISTS intrusion_dispatch_states(job_id TEXT PRIMARY KEY REFERENCES runtime_jobs(id),state TEXT NOT NULL CHECK(state IN ('prepared','sent')),payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64));
CREATE TABLE IF NOT EXISTS runtime_native_retry_attempts(job_id TEXT PRIMARY KEY REFERENCES runtime_jobs(id),granted_at TEXT NOT NULL,attempt_id TEXT NOT NULL,payload_sha256 TEXT NOT NULL,CHECK(length(attempt_id)=32 AND length(payload_sha256)=64));
CREATE TABLE IF NOT EXISTS app_registry_update_requests(idempotency_key TEXT PRIMARY KEY,actor_id TEXT NOT NULL,app_id TEXT NOT NULL,version TEXT NOT NULL,sha256 TEXT NOT NULL,provider TEXT NOT NULL,scope TEXT NOT NULL,job_id TEXT NOT NULL UNIQUE REFERENCES runtime_jobs(id),created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS app_registry_install_requests(idempotency_key TEXT PRIMARY KEY,actor_id TEXT NOT NULL,app_id TEXT NOT NULL,request_sha256 TEXT NOT NULL,version TEXT NOT NULL,sha256 TEXT NOT NULL,provider TEXT NOT NULL CHECK(provider IN ('runtime','panel-module','compose')),scope TEXT NOT NULL,target TEXT NOT NULL,job_id TEXT NOT NULL UNIQUE,runtime_job_id TEXT UNIQUE REFERENCES runtime_jobs(id),job_payload_sha256 TEXT NOT NULL,created_at TEXT NOT NULL,CHECK((provider='compose' AND runtime_job_id IS NULL) OR (provider IN ('runtime','panel-module') AND runtime_job_id IS NOT NULL AND runtime_job_id=job_id)));
CREATE TABLE IF NOT EXISTS app_registry_compose_dispatch_refusals(job_id TEXT PRIMARY KEY REFERENCES app_registry_install_requests(job_id), created_at TEXT NOT NULL);
 INSERT OR IGNORE INTO schema_migrations VALUES(1, strftime('%Y-%m-%dT%H:%M:%SZ','now'));
 `)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{DB: db}
	if err = s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateDatabases(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateDatabaseConnectionHistory(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateSiteSettings(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateRuntimeLifecycle(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migratePHPExtensions(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateAccountSecurity(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateAccountProfile(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateSessionPolicy(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateCertificates(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateACME(); err != nil {
		s.DB.Close()
		return nil, err
	}
	if err = s.migrateDatabaseImports(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateDatabaseAccounts(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateDatabaseLifecycle(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateDatabaseOverwrite(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMonitoring(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMonitorDiskIO(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMonitorAccounting(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMonitorUtilization(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSchedules(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateRemoteBackups(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateFileShares(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSMTP(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migratePanelAccess(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSecurity(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSystemBackups(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateBackupCollections(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateRecoveryExports(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSFTP(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateNotifications(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateOutboundNotifications(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateRuntimeBundles(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateAppSites(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSiteArchives(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSiteApplyAcknowledgements(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateLoginEvents(); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateNotificationPolicy(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateNotificationChannels(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSiteSecurityScan(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateAppModules(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateAnalytics(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateRabbitMQMigrationRequests(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMemcachedUpdates(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateMemcachedUnixControls(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateLoadBalanceStreamControls(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateLoadBalanceStreamInstallRequests(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateIntrusionRequests(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateWAFCountryRequests(); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateSSHChanges(); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateScheduleStatistics(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateMonthlySchedules(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateDatabaseBackupProvenance(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateDatabaseRestoreCleanup(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateDatabaseRestoreNoWork(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateDatabaseRestoreRecovery(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = MigrateScheduleRunContexts(db, Now()); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.migrateACMEEAB(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}
func (s *Store) Audit(actor, action, target, result string) error {
	_, err := s.DB.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,?,?)`, actor, action, target, result, Now())
	return err
}
func (s *Store) UserCount() int {
	var n int
	_ = s.DB.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	return n
}
func (s *Store) Site(id string) (Site, error) {
	return siteByID(s.DB, id)
}

func siteByID(db accessReader, id string) (Site, error) {
	var x Site
	var settings string
	err := db.QueryRow(`SELECT id,name,domain,slug,status,created_at,updated_at,runtime_instance_id,php_version_id,settings_json,settings_revision FROM sites WHERE id=? AND status!='archived' AND NOT EXISTS(SELECT 1 FROM site_archives a WHERE a.site_id=sites.id)`, id).Scan(&x.ID, &x.Name, &x.Domain, &x.Slug, &x.Status, &x.CreatedAt, &x.UpdatedAt, &x.RuntimeInstanceID, &x.PHPVersionID, &settings, &x.SettingsRevision)
	if err == nil {
		err = json.Unmarshal([]byte(settings), &x.Settings)
		x.Settings = DefaultSiteSettings(x.Settings)
	}
	return x, err
}
func (s *Store) Sites() ([]Site, error) {
	rows, err := s.DB.Query(`SELECT id,name,domain,slug,status,created_at,updated_at,runtime_instance_id,php_version_id,settings_json,settings_revision FROM sites WHERE status!='archived' AND NOT EXISTS(SELECT 1 FROM site_archives a WHERE a.site_id=sites.id) ORDER BY created_at DESC,rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var x Site
		var settings string
		if err = rows.Scan(&x.ID, &x.Name, &x.Domain, &x.Slug, &x.Status, &x.CreatedAt, &x.UpdatedAt, &x.RuntimeInstanceID, &x.PHPVersionID, &settings, &x.SettingsRevision); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(settings), &x.Settings); err != nil {
			return nil, err
		}
		x.Settings = DefaultSiteSettings(x.Settings)
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) CreateSite(name, slug, key, actor string, php ...string) (string, error) {
	return s.CreateSiteAtDomain(name, slug, "", key, actor, php...)
}
func (s *Store) CreateSiteAtDomain(name, slug, domain, key, actor string, php ...string) (string, error) {
	release := ""
	if len(php) > 0 {
		release = php[0]
	}
	return s.createSiteAtDomain(name, slug, domain, key, actor, release, nil, "", 0)
}
func (s *Store) CreateSiteAtDomainWithPHPSettings(name, slug, domain, key, actor, release string, settings *PHPSettings) (string, error) {
	if settings == nil {
		return s.CreateSiteAtDomain(name, slug, domain, key, actor, release)
	}
	initial := DefaultSiteSettings(SiteSettings{PHP: settings})
	return s.createSiteAtDomain(name, slug, domain, key, actor, release, &initial, "", 0)
}
func (s *Store) createSiteAtDomain(name, slug, domain, key, actor, release string, initial *SiteSettings, appProjectID string, appHostPort int) (string, error) {
	requested, err := prepareSiteCreation(name, slug, domain, actor, release, initial, appProjectID, appHostPort)
	if err != nil {
		return "", err
	}
	if id, err := observeSiteCreation(s.DB, key, requested); id != "" || err != nil {
		return id, err
	}
	// Availability applies to a new creation, never to observing a saved job.
	if r, ok := runtimecatalog.Find(release); release != "" && (!ok || r.Family != "php" || !s.RuntimeInstalled(release)) {
		return "", errors.New("请先安装所选 PHP 版本")
	}
	if requested.Settings != nil {
		if err := s.validatePHPExtensions(release, requested.Settings.PHP); err != nil {
			return "", err
		}
	}
	domain, initial = requested.Creation.Domain, requested.Settings
	settingsJSON := "{}"
	if initial != nil {
		encoded, err := json.Marshal(initial)
		if err != nil {
			return "", err
		}
		settingsJSON = string(encoded)
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Recheck within the transaction: a competing first submission may have
	// registered the key since the read-only preflight.
	if id, err := observeSiteCreation(tx, key, requested); id != "" || err != nil {
		return id, err
	}
	siteID, jobID, now := ID(), ID(), Now()
	_, err = tx.Exec(`INSERT INTO sites(id,name,slug,domain,status,created_at,updated_at,settings_json) VALUES(?,?,?,?,?,?,?,?)`, siteID, name, slug, domain, "provisioning", now, now, settingsJSON)
	if err != nil {
		return "", errors.New("站点标识或域名已存在")
	}
	if _, err = tx.Exec(`INSERT INTO site_domains(domain,site_id) VALUES(?,?)`, domain, siteID); err != nil {
		return "", errors.New("域名已被其他站点绑定或预留")
	}
	if appProjectID != "" {
		if name, err := reservedPhpMyAdminProject(tx, appProjectID, ""); err != nil || name != "" {
			return "", errors.New("此应用项目在另一个入口切换任务中")
		}
		if _, err = tx.Exec(`INSERT INTO app_site_bindings(site_id,project_id,host_port,created_at) VALUES(?,?,?,?)`, siteID, appProjectID, appHostPort, now); err != nil {
			return "", errors.New("该应用项目已绑定网站")
		}
	}
	var idem any
	if key != "" {
		idem = key
	}
	payload, _ := json.Marshal(requested)
	_, err = tx.Exec(`INSERT INTO jobs(id,site_id,kind,state,idempotency_key,created_at,updated_at,payload) VALUES(?,?,'create_site','queued',?,?,?,?)`, jobID, siteID, idem, now, now, string(payload))
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'site.create',?,'queued',?)`, actor, domain, now)
	if err != nil {
		return "", err
	}
	return jobID, tx.Commit()
}
func (s *Store) QueueSiteAction(id, kind, actor string) (string, error) {
	return s.queueSiteAction(id, kind, actor, "")
}

func (s *Store) queueSiteAction(id, kind, actor, actorID string) (string, error) {
	if kind != "enable_site" && kind != "disable_site" {
		return "", errors.New("不支持的操作")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	x, err := siteByID(tx, id)
	if err != nil {
		return "", errors.New("站点不存在")
	}
	if x.Status == "provisioning" {
		return "", errors.New("站点尚未完成创建，请先处理创建任务")
	}
	if x.Status == "needs_attention" {
		return "", errors.New("请先核对并重试异常任务")
	}
	if kind == "enable_site" && actorID != "" {
		if err = authorizeSiteProxyActivation(tx, actorID, x); err != nil {
			return "", err
		}
	}
	jobID, now := ID(), Now()
	_, err = tx.Exec(`INSERT INTO jobs(id,site_id,kind,state,created_at,updated_at) VALUES(?,?,?,'queued',?,?)`, jobID, id, kind, now, now)
	if err != nil {
		return "", errors.New("该站点已有运行中的任务")
	}
	_, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,'queued',?)`, actor, kind, x.Domain, now)
	if err != nil {
		return "", err
	}
	return jobID, tx.Commit()
}

const jobSelect = `SELECT j.id,j.site_id,s.name,j.kind,j.state,j.error,j.created_at,j.updated_at,j.steps,'' AS target_id,j.payload,0 AS retry_blocked
FROM jobs j JOIN sites s ON j.site_id=s.id
UNION ALL SELECT r.id,'',r.target_id,r.kind,r.state,r.error,r.created_at,r.updated_at,r.steps,r.target_id,CASE WHEN r.kind='switch_apache' THEN r.payload ELSE '{}' END,
CASE WHEN r.kind='switch_apache' OR (` + runtimeLoadBalanceReplayBlocked + `) THEN 1 ELSE 0 END FROM runtime_jobs r
UNION ALL SELECT j.id,'',s.name,j.kind,j.state,j.error,j.created_at,j.updated_at,j.steps,j.target_id,j.payload,0
FROM mysql_jobs j JOIN mysql_servers s ON s.id=j.target_id
UNION ALL SELECT o.id,o.site_id,s.name,'acme_certificate',o.state,o.error,o.created_at,o.updated_at,o.steps,o.site_id,'{}',0
FROM acme_orders o JOIN sites s ON s.id=o.site_id`

func addDatabaseJobSummary(j *Job) {
	if j.Kind == "restore_database" {
		var op DatabaseOperation
		if json.Unmarshal([]byte(j.Payload), &op) == nil {
			j.WholeInstanceRestore = WholeInstanceDatabaseRestore(op.Restore)
		}
	}
	if j.Kind != "backup_database" {
		return
	}
	var payload struct {
		Database struct {
			Name string `json:"name"`
		} `json:"database"`
	}
	if json.Unmarshal([]byte(j.Payload), &payload) == nil && ValidDatabaseName(payload.Database.Name) {
		j.DatabaseName = payload.Database.Name
	}
}

func (s *Store) Jobs() ([]Job, error) {
	rows, err := s.DB.Query(jobSelect + ` ORDER BY created_at DESC,id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Job{}
	for rows.Next() {
		var j Job
		var steps string
		if err = rows.Scan(&j.ID, &j.SiteID, &j.SiteName, &j.Kind, &j.State, &j.Error, &j.CreatedAt, &j.UpdatedAt, &steps, &j.TargetID, &j.Payload, &j.RetryBlocked); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(steps), &j.Steps)
		if j.Steps == nil {
			j.Steps = []Step{}
		}
		addDatabaseJobSummary(&j)
		j.RecoveryRequested = siteRecoveryToken(j.Payload) != ""
		out = append(out, j)
	}
	return out, rows.Err()
}
func (s *Store) Job(id string) (Job, error) {
	var j Job
	if !ValidID(id) {
		return j, sql.ErrNoRows
	}
	var steps string
	e := s.DB.QueryRow(`SELECT * FROM (`+jobSelect+`) WHERE id=?`, id).Scan(&j.ID, &j.SiteID, &j.SiteName, &j.Kind, &j.State, &j.Error, &j.CreatedAt, &j.UpdatedAt, &steps, &j.TargetID, &j.Payload, &j.RetryBlocked)
	if e == nil {
		e = json.Unmarshal([]byte(steps), &j.Steps)
		if j.Steps == nil {
			j.Steps = []Step{}
		}
		addDatabaseJobSummary(&j)
		j.RecoveryRequested = siteRecoveryToken(j.Payload) != ""
	}
	return j, e
}

func (s *Store) Recover() error {
	// WAF updates and marked intrusion jobs observe the original Root receipt.
	// Older signed mutations retain their existing manual reconciliation path.
	if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state='needs_attention',error='签名安全软件原执行结果待核对' WHERE state='running'
		AND kind IN ('software_install','software_update') AND target_id IN ('nginx-waf','system-hardening','intrusion-prevention')
		AND CASE WHEN json_valid(payload) THEN json_type(payload,'$.signed_security')='object'
			AND NOT (kind='software_update' AND target_id='nginx-waf' AND json_extract(payload,'$.version') IN (?,?,?,?))
			AND NOT (target_id='intrusion-prevention' AND COALESCE(json_extract(payload,'$.intrusion_dispatch'),'') IN ('prepared','sent')) ELSE 0 END`,
		wafSharedUpgradeVersion, appcatalog.CountryDataDebian12Version, appcatalog.CountryDataUbuntuLTSVersion, appcatalog.CountryDataOperationsVersion); err != nil {
		return err
	}
	if _, err := s.DB.Exec(`UPDATE mariadb_backup_jobs SET state='queued',updated_at=? WHERE state='running'`, Now()); err != nil {
		return err
	}

	_, err := s.DB.Exec(`
 UPDATE jobs SET state='queued',error='' WHERE state='running' AND kind IN ('create_site','switch_php','configure_site','enable_site','disable_site','archive_site','restore_archive') AND CASE WHEN json_valid(payload) THEN json_type(payload,'$.root_apply_request')='object' ELSE 0 END;
 UPDATE sites SET status='needs_attention' WHERE id IN (SELECT site_id FROM jobs WHERE state='running' AND kind!='backup_site'); UPDATE jobs SET state='queued',error='' WHERE state='running' AND kind='backup_site'; UPDATE jobs SET state='needs_attention',error='服务曾中断；请核对并重试，执行器将按资源标识检查已有结果。' WHERE state='running'; UPDATE runtime_jobs SET state='needs_attention',error='Apache 原切换曾中断；仅核对原生回执，不自动重新排队。' WHERE state='running' AND kind='switch_apache'; UPDATE runtime_jobs SET state='needs_attention',error='原 Nginx 服务操作曾中断，请核对实际状态。' WHERE state='running' AND kind='control_nginx'; UPDATE runtime_jobs SET state='queued' WHERE state='running' AND kind NOT IN ('switch_apache','control_nginx') AND id NOT IN(SELECT job_id FROM load_balance_stream_install_requests) AND NOT(target_id='load-balance'AND kind IN('software_install','software_update')AND CASE WHEN json_valid(payload)THEN json_extract(payload,'$.version') ELSE '' END='1.9.0'); UPDATE mysql_jobs SET state='queued' WHERE state='running'; UPDATE acme_orders SET state='queued' WHERE state='running'`)
	return err
}
func (s *Store) NextJob() (Job, error) {
	var j Job
	err := s.DB.QueryRow(`SELECT id,site_id,kind,payload FROM jobs WHERE state='queued' AND kind!='backup_site' ORDER BY created_at,rowid LIMIT 1`).Scan(&j.ID, &j.SiteID, &j.Kind, &j.Payload)
	if err != nil {
		return j, err
	}
	result, err := s.DB.Exec(`UPDATE jobs SET state='running',updated_at=? WHERE id=? AND state='queued'`, Now(), j.ID)
	if err != nil {
		return j, err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return j, errors.New("任务已被领取")
	}
	return j, nil
}
func (s *Store) Finish(j Job, status, detail string, steps []Step) error {
	return s.finish(j, status, detail, steps, nil)
}
func (s *Store) finish(j Job, status, detail string, steps []Step, receipt *SiteApplyOperation) error {
	state := "succeeded"
	if detail != "" {
		state = "failed"
	}
	if (j.Kind == "restore_archive" || j.Kind == "restore_site") && status == "needs_attention" {
		state = "needs_attention"
	}
	raw, _ := json.Marshal(steps)
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if j.Kind == "restore_archive" {
		if err = finishArchiveRestoreReservation(tx, j, status, detail, receipt); err != nil {
			return err
		}
	}
	if receipt != nil {
		if err = enqueueSiteApplyAcknowledgement(tx, j, *receipt); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`UPDATE jobs SET state=?,error=?,steps=?,updated_at=?,payload=CASE WHEN json_valid(payload) THEN CASE WHEN json_type(payload,'$.root_site_recovery_id')='text' THEN json_remove(json_set(payload,'$.root_site_recovery_last_id',json_extract(payload,'$.root_site_recovery_id')),'$.root_site_recovery_id') ELSE payload END ELSE payload END WHERE id=?`, state, detail, string(raw), Now(), j.ID); err != nil {
		return err
	}
	if detail == "" && (j.Kind == "switch_php" || j.Kind == "create_site") {
		var p JobPayload
		if err = json.Unmarshal([]byte(j.Payload), &p); err != nil {
			return err
		}
		if err = bindPHP(tx, j.SiteID, p.ReleaseID); err != nil {
			return err
		}
	}
	if detail == "" && j.Kind == "configure_site" {
		if err = finishSiteSettings(tx, j); err != nil {
			return err
		}
	}
	if detail == "" && j.Kind == "archive_site" {
		if err = finishSiteArchive(tx, j.SiteID); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`UPDATE sites SET status=?,updated_at=? WHERE id=?`, status, Now(), j.SiteID); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor',?,?,?,?)`, j.Kind, j.SiteID, state, Now()); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Retry(id, actor string) error {
	return s.retryForActor(id, actor, "")
}

func (s *Store) retryForActor(id, actor, actorID string) error {
	var count int
	_ = s.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE id=?`, id).Scan(&count)
	if count > 0 {
		return s.RetryRuntime(id, actor)
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind, payload, siteID, siteStatus, sitePHP string
	var revision int64
	if err = tx.QueryRow(`SELECT j.kind,j.payload,j.site_id,s.settings_revision,s.status,s.php_version_id FROM jobs j JOIN sites s ON s.id=j.site_id WHERE j.id=?`, id).Scan(&kind, &payload, &siteID, &revision, &siteStatus, &sitePHP); err != nil {
		return err
	}
	if kind == "restore_archive" {
		return errors.New("归档恢复不能沿用普通任务重试；须先核对原恢复事务与当前归档资料")
	}
	if siteRecoveryKind(kind) && siteStatus == "archived" {
		return errors.New("网站已归档，历史变更任务不能重试")
	}
	if siteRecoveryKind(kind) && siteStatus == "needs_attention" && hasFrozenSiteApply(payload) {
		return errors.New("请先核对并恢复原网站任务，再明确重试")
	}
	if actorID != "" && kind == "enable_site" {
		site, siteErr := siteByID(tx, siteID)
		if siteErr != nil {
			return siteErr
		}
		if err = authorizeSiteProxyActivation(tx, actorID, site); err != nil {
			return err
		}
	}
	if kind == "configure_site" || kind == "switch_php" {
		var p JobPayload
		_ = json.Unmarshal([]byte(payload), &p)
		if kind == "configure_site" && p.ExpectedRevision != revision {
			return errors.New("网站设置已更新，旧任务不能重试")
		}
		if p.PhpMyAdminMove != nil {
			return errors.New("请在 phpMyAdmin 核对当前入口和目标运行环境后重新提交")
		}
		if actorID != "" && kind == "configure_site" && p.Settings != nil {
			site, siteErr := siteByID(tx, siteID)
			if siteErr != nil {
				return siteErr
			}
			if err = authorizeSiteProxyChange(tx, actorID, site, *p.Settings); err != nil {
				return err
			}
			if siteStatus != "running" && p.PreviousStatus != "stopped" {
				site.Settings = *p.Settings
				if err = authorizeSiteProxyActivation(tx, actorID, site); err != nil {
					return err
				}
			}
		}
		if kind == "switch_php" && p.ExpectedPHPBinding != nil &&
			(!p.ExpectedPHPBinding.matches(sitePHP, revision) || siteStatus != p.PreviousStatus && siteStatus != "needs_attention") {
			return errors.New("站点环境已更新，请重新发起 PHP 切换")
		}
	}
	r, err := tx.Exec(`UPDATE jobs SET state='queued',error='',updated_at=? WHERE id=? AND state IN ('failed','needs_attention')`, Now(), id)
	if err != nil {
		return errors.New("该站点已有运行中的任务")
	}
	n, _ := r.RowsAffected()
	if n != 1 {
		return fmt.Errorf("任务不存在或当前状态不能重试")
	}
	// An explicit retry is a new attempt; startup recovery retains the frozen
	// attempt instead. Root still rejects any unresolved prior mutation.
	if kind == "create_site" || siteRecoveryKind(kind) {
		if _, err = tx.Exec(`UPDATE jobs SET payload=json_remove(payload,'$.root_apply_request','$.root_site_recovery_id','$.root_site_recovery_last_id') WHERE id=? AND json_valid(payload)`, id); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'job.retry',?,'queued',?)`, actor, id, Now())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// RecordNginxInventory persists only evidence obtained from the trusted executor.
func (s *Store) RecordNginxInventory(version, architecture string) error {
	if version == "" {
		return errors.New("missing detected Nginx version")
	}
	versionID := Hash("nginx:" + version)[:32]
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO runtime_versions(id,family,version,channel,source_url,verification) VALUES(?,'nginx',?,'distribution',?,'verified_base') ON CONFLICT(family,version) DO UPDATE SET source_url=excluded.source_url,verification='verified_base'`, versionID, version, runtimecatalog.NginxPackageURL(runtimecatalog.HostPlatform()))
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO runtime_installations(id,version_id,binary_path,architecture,detected_at) VALUES('nginx-system',?,'/usr/sbin/nginx',?,?) ON CONFLICT(id) DO UPDATE SET version_id=excluded.version_id,architecture=excluded.architecture,detected_at=excluded.detected_at`, versionID, architecture, Now())
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO runtime_instances(id,installation_id,family,name,service_name,port,config_path) VALUES('nginx-ingress','nginx-system','nginx','development-ingress','nginx',19101,'/etc/nginx/nginx.conf') ON CONFLICT(id) DO NOTHING`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
