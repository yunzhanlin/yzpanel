package core

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type MariaDBBackupJob struct {
	ID         string          `json:"id"`
	Database   MariaDBDatabase `json:"database"`
	Instance   MariaDBInstance `json:"instance"`
	ArtifactID string          `json:"artifact_id"`
	State      string          `json:"state"`
	Error      string          `json:"error,omitempty"`
	Backup     *MariaDBBackup  `json:"backup,omitempty"`
	CreatedAt  string          `json:"created_at"`
	UpdatedAt  string          `json:"updated_at"`
}

func (s *Store) migrateBackupCollections() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS mariadb_registered_backups(id TEXT PRIMARY KEY,database_id TEXT NOT NULL,instance_id TEXT NOT NULL,database_name TEXT NOT NULL,instance_name TEXT NOT NULL,release_id TEXT NOT NULL,bytes INTEGER NOT NULL,sha256 TEXT NOT NULL,created_at TEXT NOT NULL,origin TEXT NOT NULL);
INSERT OR IGNORE INTO mariadb_registered_backups SELECT id,database_id,instance_id,database_name,instance_name,release_id,bytes,sha256,created_at,'scheduled' FROM mariadb_schedule_backups;
CREATE TABLE IF NOT EXISTS mariadb_backup_jobs(id TEXT PRIMARY KEY,database_id TEXT NOT NULL,instance_id TEXT NOT NULL,payload TEXT NOT NULL,artifact_id TEXT NOT NULL UNIQUE,state TEXT NOT NULL,error TEXT NOT NULL DEFAULT '',result TEXT NOT NULL DEFAULT '',idempotency_key TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_mariadb_backup_job ON mariadb_backup_jobs(database_id) WHERE state IN ('queued','running');
CREATE TABLE IF NOT EXISTS backup_collections(id TEXT PRIMARY KEY,state TEXT NOT NULL,idempotency_key TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,error TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS one_active_backup_collection ON backup_collections((1)) WHERE state='running';
CREATE TABLE IF NOT EXISTS backup_collection_members(collection_id TEXT NOT NULL REFERENCES backup_collections(id),ordinal INTEGER NOT NULL,kind TEXT NOT NULL,target_id TEXT NOT NULL,payload TEXT NOT NULL,child_job_id TEXT NOT NULL DEFAULT '',artifact_id TEXT NOT NULL DEFAULT '',state TEXT NOT NULL DEFAULT 'pending',error TEXT NOT NULL DEFAULT '',PRIMARY KEY(collection_id,ordinal));
INSERT OR IGNORE INTO schema_migrations VALUES(53,strftime('%Y-%m-%dT%H:%M:%SZ','now'));`)
	return err
}

func validRegisteredMariaDBBackup(b MariaDBBackup, i MariaDBInstance) bool {
	_, err := hex.DecodeString(b.SHA256)
	_, dateErr := time.Parse(time.RFC3339, b.CreatedAt)
	return ValidID(b.ID) && ValidID(b.DatabaseID) && ValidID(b.InstanceID) && b.InstanceID == i.ID && ValidDatabaseName(b.DatabaseName) && b.Version == strings.TrimPrefix(i.ReleaseID, "mariadb-") && ValidateMariaDBInstance(i) == nil && b.Bytes > 0 && b.Bytes <= 4*1024*1024*1024 && len(b.SHA256) == 64 && err == nil && dateErr == nil
}

func recordRegisteredMariaDBBackup(tx *sql.Tx, b MariaDBBackup, i MariaDBInstance, origin string) error {
	if !validRegisteredMariaDBBackup(b, i) || origin != "manual" && origin != "scheduled" {
		return errors.New("MariaDB 登记产物身份、版本或摘要无效")
	}
	_, err := tx.Exec(`INSERT INTO mariadb_registered_backups VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, b.ID, b.DatabaseID, b.InstanceID, b.DatabaseName, i.Name, i.ReleaseID, b.Bytes, b.SHA256, b.CreatedAt, origin)
	if err != nil {
		return err
	}
	var databaseID, instanceID, name, release, sha, created string
	var size int64
	err = tx.QueryRow(`SELECT database_id,instance_id,database_name,release_id,bytes,sha256,created_at FROM mariadb_registered_backups WHERE id=?`, b.ID).Scan(&databaseID, &instanceID, &name, &release, &size, &sha, &created)
	if err != nil || databaseID != b.DatabaseID || instanceID != b.InstanceID || name != b.DatabaseName || release != i.ReleaseID || size != b.Bytes || sha != b.SHA256 || created != b.CreatedAt {
		return errors.New("MariaDB 备份登记与原身份不一致")
	}
	return nil
}

func (s *Store) RegisteredMariaDBBackup(id string) (MariaDBBackup, error) {
	var b MariaDBBackup
	var release string
	err := s.DB.QueryRow(`SELECT id,database_id,instance_id,database_name,release_id,bytes,sha256,created_at FROM mariadb_registered_backups WHERE id=?`, id).Scan(&b.ID, &b.DatabaseID, &b.InstanceID, &b.DatabaseName, &release, &b.Bytes, &b.SHA256, &b.CreatedAt)
	b.Version = strings.TrimPrefix(release, "mariadb-")
	return b, err
}

func (s *Store) QueueMariaDBBackup(d MariaDBDatabase, i MariaDBInstance, key, actor string) (string, error) {
	if key == "" {
		key = ID()
	}
	if len(key) > 128 || ValidateMariaDBDatabase(d) != nil || ValidateMariaDBInstance(i) != nil || d.InstanceID != i.ID || i.Status != "running" {
		return "", errors.New("MariaDB 备份目标身份或运行状态无效")
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var id, payload string
	err = tx.QueryRow(`SELECT id,payload FROM mariadb_backup_jobs WHERE idempotency_key=?`, key).Scan(&id, &payload)
	if err == nil {
		var old MariaDBBackupJob
		if json.Unmarshal([]byte(payload), &old) != nil || old.Database.ID != d.ID || old.Database.InstanceID != d.InstanceID || old.Database.Name != d.Name || old.Instance.ID != i.ID || old.Instance.ReleaseID != i.ReleaseID {
			return "", errors.New("MariaDB 备份幂等键已用于其他目标")
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	j := MariaDBBackupJob{ID: ID(), Database: d, Instance: i, ArtifactID: ID(), State: "queued", CreatedAt: Now(), UpdatedAt: Now()}
	raw, _ := json.Marshal(j)
	if _, err = tx.Exec(`INSERT INTO mariadb_backup_jobs(id,database_id,instance_id,payload,artifact_id,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,'queued',?,?,?)`, j.ID, d.ID, i.ID, string(raw), j.ArtifactID, key, j.CreatedAt, j.UpdatedAt); err != nil {
		return "", errors.New("MariaDB 数据库已有备份任务或幂等键冲突")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'mariadb.backup.queue',?,'queued',?)`, actor, d.ID, Now()); err != nil {
		return "", err
	}
	return j.ID, tx.Commit()
}

func scanMariaDBBackupJob(row interface{ Scan(...any) error }) (MariaDBBackupJob, error) {
	var j MariaDBBackupJob
	var raw, result string
	err := row.Scan(&j.ID, &raw, &j.ArtifactID, &j.State, &j.Error, &result, &j.CreatedAt, &j.UpdatedAt)
	if err != nil {
		return j, err
	}
	var captured MariaDBBackupJob
	if json.Unmarshal([]byte(raw), &captured) != nil || captured.ID != j.ID || captured.ArtifactID != j.ArtifactID {
		return j, errors.New("MariaDB 备份任务身份损坏")
	}
	j.Database, j.Instance = captured.Database, captured.Instance
	if result != "" {
		var b MariaDBBackup
		if json.Unmarshal([]byte(result), &b) != nil {
			return j, errors.New("MariaDB 备份结果损坏")
		}
		j.Backup = &b
	}
	return j, nil
}

func (s *Store) MariaDBBackupJob(id string) (MariaDBBackupJob, error) {
	return scanMariaDBBackupJob(s.DB.QueryRow(`SELECT id,payload,artifact_id,state,error,result,created_at,updated_at FROM mariadb_backup_jobs WHERE id=?`, id))
}

func (s *Store) executeMariaDBBackupJob(ctx context.Context, ex *ExecutorClient, id string) (MariaDBBackupJob, error) {
	j, err := s.MariaDBBackupJob(id)
	if err != nil {
		return j, err
	}
	if j.State == "succeeded" {
		return j, nil
	}
	if j.State != "queued" {
		return j, errors.New("MariaDB 备份任务正在执行或需要处理")
	}
	res, err := s.DB.Exec(`UPDATE mariadb_backup_jobs SET state='running',updated_at=? WHERE id=? AND state='queued'`, Now(), id)
	if err != nil {
		return j, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return j, errors.New("MariaDB 备份任务已被领取")
	}
	var currentDB struct {
		Databases []MariaDBDatabase `json:"databases"`
	}
	var currentInstances struct {
		Instances []MariaDBInstance `json:"instances"`
	}
	err = ex.Call(ctx, http.MethodGet, "/v1/mariadb/databases", nil, &currentDB)
	if err == nil {
		err = ex.Call(ctx, http.MethodGet, "/v1/mariadb/instances", nil, &currentInstances)
	}
	validD, validI := false, false
	for _, v := range currentDB.Databases {
		if v.ID == j.Database.ID && v.InstanceID == j.Database.InstanceID && v.Name == j.Database.Name {
			validD = true
		}
	}
	for _, v := range currentInstances.Instances {
		if v.ID == j.Instance.ID && v.Name == j.Instance.Name && v.ReleaseID == j.Instance.ReleaseID && v.Status == "running" {
			validI = true
		}
	}
	if err == nil && (!validD || !validI) {
		err = errors.New("MariaDB 备份目标身份、版本或状态已变化")
	}
	var b MariaDBBackup
	if err == nil {
		err = ex.Call(ctx, http.MethodPost, "/v1/mariadb/databases/"+j.Database.ID+"/backup", map[string]string{"id": j.ArtifactID}, &b)
	}
	if ctx.Err() != nil {
		return j, ctx.Err()
	} // Restart reclaims same artifact identity.
	if err == nil && (b.ID != j.ArtifactID || b.DatabaseID != j.Database.ID || b.DatabaseName != j.Database.Name || !validRegisteredMariaDBBackup(b, j.Instance)) {
		err = errors.New("MariaDB 返回产物与预留身份不一致")
	}
	if err != nil {
		message := err.Error()
		if len(message) > 500 {
			message = message[:500]
		}
		_, saveErr := s.DB.Exec(`UPDATE mariadb_backup_jobs SET state='failed',error=?,updated_at=? WHERE id=? AND state='running'`, message, Now(), id)
		if saveErr != nil {
			return j, saveErr
		}
		return s.MariaDBBackupJob(id)
	}
	if err = s.finishMariaDBBackupJob(j, b); err != nil {
		_, _ = s.DB.Exec(`UPDATE mariadb_backup_jobs SET state='failed',error='备份产物已完成，但登记失败，请按原编号核对',updated_at=? WHERE id=? AND state='running'`, Now(), id)
		return j, err
	}
	return s.MariaDBBackupJob(id)
}

func (s *Store) finishMariaDBBackupJob(j MariaDBBackupJob, b MariaDBBackup) error {
	id := j.ID
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = recordRegisteredMariaDBBackup(tx, b, j.Instance, "manual"); err != nil {
		return err
	}
	raw, _ := json.Marshal(b)
	res, err := tx.Exec(`UPDATE mariadb_backup_jobs SET state='succeeded',result=?,error='',updated_at=? WHERE id=? AND state='running'`, string(raw), Now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("MariaDB 备份任务状态变化")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return nil
}

func RunMariaDBBackupWorker(ctx context.Context, s *Store, ex *ExecutorClient) {
	if ex == nil {
		return
	}
	client := *ex.Client
	client.Timeout = 30 * time.Minute
	long := &ExecutorClient{Client: &client}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var id string
			if s.DB.QueryRow(`SELECT id FROM mariadb_backup_jobs WHERE state='queued' ORDER BY created_at,rowid LIMIT 1`).Scan(&id) == nil {
				_, _ = s.executeMariaDBBackupJob(ctx, long, id)
			}
		}
	}
}
