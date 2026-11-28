package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// A closed rejection contract, bound to the exact operation by the Executor.
// It does not authorize dispatch, allocate another ID or change old outcomes.
const RecoveryExportMemoryRejectionCode = "recovery_export_kdf_memory_v1"
const recoveryExportMemoryNotice = "当前可用内存不足或服务限额无法确认，至少需要384 MiB有效余量。请检查内存后输入原密码继续此任务。"

func recoveryExportDispatchError(v RecoveryExport, err error, uncertain string) RecoveryExport {
	v.Error = uncertain
	if v.Phase == "waiting_memory" {
		v.Phase = "waiting_executor"
	}
	var rejection *ExecutorHTTPError
	if errors.As(err, &rejection) && rejection.Status == 409 && rejection.Code == RecoveryExportMemoryRejectionCode && rejection.OperationID == v.ID {
		if v.State == "running" {
			v.State = "interrupted"
		}
		v.Phase, v.Error = "waiting_memory", recoveryExportMemoryNotice
	}
	v.UpdatedAt = Now()
	return v
}

// The transient passphrase is bound by HMAC, never stored in a job or audit.
type RecoveryExportRequest struct {
	ID         string       `json:"id"`
	Backup     SystemBackup `json:"backup"`
	NativeWAF  bool         `json:"native_waf"`
	Passphrase string       `json:"passphrase"`
}
type RecoveryExport struct {
	ID         string       `json:"id"`
	Backup     SystemBackup `json:"backup"`
	NativeWAF  bool         `json:"native_waf"`
	State      string       `json:"state"`
	Phase      string       `json:"phase"`
	Bytes      int64        `json:"bytes"`
	SHA256     string       `json:"sha256,omitempty"`
	Format     string       `json:"format,omitempty"`
	Members    int          `json:"members"`
	Components int          `json:"native_waf_components"`
	Error      string       `json:"error,omitempty"`
	CreatedAt  string       `json:"created_at"`
	UpdatedAt  string       `json:"updated_at"`
}

func (s *Store) migrateRecoveryExports() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS recovery_exports(
id TEXT PRIMARY KEY,snapshot_id TEXT NOT NULL REFERENCES system_backups(id),snapshot_json TEXT NOT NULL,
native_waf INTEGER NOT NULL,state TEXT NOT NULL,phase TEXT NOT NULL,request_hmac TEXT NOT NULL,
idempotency_key TEXT NOT NULL UNIQUE,bytes INTEGER NOT NULL DEFAULT 0,sha256 TEXT NOT NULL DEFAULT '',
format TEXT NOT NULL DEFAULT '',members INTEGER NOT NULL DEFAULT 0,components INTEGER NOT NULL DEFAULT 0,
error TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
DROP INDEX IF EXISTS one_active_recovery_export;
CREATE UNIQUE INDEX one_active_recovery_export ON recovery_exports((1)) WHERE state IN ('reserved','running','interrupted');
INSERT OR IGNORE INTO schema_migrations VALUES(55,strftime('%Y-%m-%dT%H:%M:%SZ','now'));`)
	return err
}
func (s *Store) recoveryExportFingerprint(b SystemBackup, native bool, password string) string {
	h := hmac.New(sha256.New, s.encryptionKey)
	h.Write([]byte("panel-recovery-export-request-v1\x00"))
	raw, _ := json.Marshal(struct {
		Backup   SystemBackup
		Native   bool
		Password string
	}{b, native, password})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) ReserveRecoveryExport(snapshotID string, native bool, password, key, actor string) (RecoveryExport, error) {
	s.recoveryExportMu.Lock()
	defer s.recoveryExportMu.Unlock()
	var empty RecoveryExport
	if !ValidID(snapshotID) || key == "" || len(key) > 128 || len(password) < 12 || len(password) > 256 || strings.TrimSpace(actor) == "" {
		return empty, errors.New("恢复集合参数或幂等键无效")
	}
	b, err := s.SystemBackup(snapshotID)
	if err != nil {
		return empty, errors.New("控制面快照不存在")
	}
	fingerprint := s.recoveryExportFingerprint(b, native, password)
	tx, err := s.DB.Begin()
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	var prior, stored string
	err = tx.QueryRow(`SELECT id,request_hmac FROM recovery_exports WHERE idempotency_key=?`, key).Scan(&prior, &stored)
	if err == nil {
		if !hmac.Equal([]byte(stored), []byte(fingerprint)) {
			return empty, errors.New("同一操作编号的快照、范围或恢复密码已变化")
		}
		tx.Rollback()
		return s.RecoveryExport(prior)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, err
	}
	raw, _ := json.Marshal(b)
	id, now := ID(), Now()
	_, err = tx.Exec(`INSERT INTO recovery_exports(id,snapshot_id,snapshot_json,native_waf,state,phase,request_hmac,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,'reserved','waiting_executor',?,?,?,?)`, id, b.ID, string(raw), native, fingerprint, key, now, now)
	if err != nil {
		return empty, errors.New("已有恢复集合正在生成，请查看原任务")
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'recovery.export.reserve',?,'reserved',?)`, actor, id, now); err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return s.RecoveryExport(id)
}

func (s *Store) ActiveRecoveryExport() (bool, error) {
	var n int
	err := s.DB.QueryRow(`SELECT count(*) FROM recovery_exports WHERE state IN ('reserved','running','interrupted')`).Scan(&n)
	return n > 0, err
}
func (s *Store) RecoveryExport(id string) (RecoveryExport, error) {
	var v RecoveryExport
	if !ValidID(id) {
		return v, errors.New("恢复集合编号无效")
	}
	var raw string
	err := s.DB.QueryRow(`SELECT id,snapshot_json,native_waf,state,phase,bytes,sha256,format,members,components,error,created_at,updated_at FROM recovery_exports WHERE id=?`, id).Scan(&v.ID, &raw, &v.NativeWAF, &v.State, &v.Phase, &v.Bytes, &v.SHA256, &v.Format, &v.Members, &v.Components, &v.Error, &v.CreatedAt, &v.UpdatedAt)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &v.Backup)
	}
	return v, err
}

func (s *Store) ValidateRecoveryExportResume(id, password string) (RecoveryExport, error) {
	v, err := s.RecoveryExport(id)
	if err != nil || len(password) < 12 || len(password) > 256 {
		return v, errors.New("恢复集合编号或恢复密码无效")
	}
	var expected string
	if err = s.DB.QueryRow(`SELECT request_hmac FROM recovery_exports WHERE id=?`, id).Scan(&expected); err != nil {
		return v, err
	}
	if !hmac.Equal([]byte(expected), []byte(s.recoveryExportFingerprint(v.Backup, v.NativeWAF, password))) {
		return v, errors.New("请输入该恢复集合原来的恢复密码")
	}
	return v, nil
}
func validRecoveryExportStatus(v RecoveryExport) bool {
	if !ValidID(v.ID) || !ValidID(v.Backup.ID) || len(v.Phase) > 80 || len(v.Error) > 500 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.UpdatedAt); err != nil {
		return false
	}
	switch v.State {
	case "reserved", "running", "interrupted", "failed":
		return v.Bytes == 0 && v.SHA256 == "" && v.Format == "" && v.Members == 0 && v.Components == 0
	case "succeeded":
		_, err := hex.DecodeString(v.SHA256)
		return v.Phase == "complete" && v.Bytes > 0 && v.Bytes <= 164*1024*1024*1024 && len(v.SHA256) == 64 && strings.ToLower(v.SHA256) == v.SHA256 && err == nil && v.Members >= 0 && v.Members <= 1000 && ((!v.NativeWAF && v.Format == "panel-recovery-set-v1" && v.Components == 0) || (v.NativeWAF && v.Format == "panel-recovery-set-v2" && v.Components == 2)) && v.Error == ""
	}
	return false
}
func (s *Store) RecordRecoveryExportStatus(v RecoveryExport) error {
	s.recoveryExportMu.Lock()
	defer s.recoveryExportMu.Unlock()
	return s.recordRecoveryExportStatus(v)
}

func (s *Store) recordRecoveryExportStatus(v RecoveryExport) error {
	if !validRecoveryExportStatus(v) {
		return errors.New("恢复集合执行状态无效")
	}
	prior, err := s.RecoveryExport(v.ID)
	if err != nil {
		return err
	}
	if prior.Backup != v.Backup || prior.NativeWAF != v.NativeWAF {
		return errors.New("恢复集合执行来源已变化")
	}
	if prior.State == "succeeded" {
		if v.State != "succeeded" || v.Bytes != prior.Bytes || v.SHA256 != prior.SHA256 || v.Format != prior.Format || v.Members != prior.Members || v.Components != prior.Components {
			return errors.New("已完成恢复集合不能被替换")
		}
		return nil
	}
	if prior.State == "failed" && v.State != "failed" {
		return errors.New("失败的恢复集合不自动重新执行")
	}
	if prior.State != "reserved" && v.State == "reserved" {
		return errors.New("恢复集合不能退回未执行状态")
	}
	oldAt, _ := time.Parse(time.RFC3339, prior.UpdatedAt)
	newAt, _ := time.Parse(time.RFC3339, v.UpdatedAt)
	if newAt.Before(oldAt) {
		return errors.New("恢复集合拒绝过期执行状态")
	}
	res, err := s.DB.Exec(`UPDATE recovery_exports SET state=?,phase=?,bytes=?,sha256=?,format=?,members=?,components=?,error=?,updated_at=? WHERE id=? AND state=? AND updated_at=?`, v.State, v.Phase, v.Bytes, v.SHA256, v.Format, v.Members, v.Components, v.Error, v.UpdatedAt, v.ID, prior.State, prior.UpdatedAt)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("恢复集合状态已变化，请读取原任务")
	}
	return nil
}

// GET/worker observations must not erase the most recent explicit admission
// rejection with an old interrupted journal. Running or terminal evidence is
// still reconciled; a new explicit POST uses RecordRecoveryExportStatus.
func (s *Store) RecordRecoveryExportObservation(v RecoveryExport) error {
	s.recoveryExportMu.Lock()
	defer s.recoveryExportMu.Unlock()
	prior, err := s.RecoveryExport(v.ID)
	if err != nil {
		return err
	}
	if !validRecoveryExportStatus(v) || prior.Backup != v.Backup || prior.NativeWAF != v.NativeWAF {
		return errors.New("恢复集合观察来源或状态无效")
	}
	if prior.Phase == "waiting_memory" && v.State == "interrupted" {
		return nil
	}
	return s.recordRecoveryExportStatus(v)
}
