package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
)

func (s *Store) executeSystemRemoteBackupCopy(ctx context.Context, ex *ExecutorClient, now time.Time) error {
	if ex == nil {
		return nil
	}
	var id, remoteID, artifactID, queuedSHA string
	var attempts int
	var queuedBytes int64
	err := s.DB.QueryRow(`SELECT id,remote_id,artifact_id,attempts,bytes,sha256 FROM system_remote_copies WHERE state='pending' AND next_attempt_at<=? ORDER BY created_at,rowid LIMIT 1`, now.Unix()).Scan(&id, &remoteID, &artifactID, &attempts, &queuedBytes, &queuedSHA)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	remote, err := s.BackupRemote(remoteID)
	if err != nil {
		return err
	}
	if !remote.Enabled {
		return nil
	}
	backup, err := s.SystemBackup(artifactID)
	if err != nil || backup.Bytes != queuedBytes || backup.SHA256 != queuedSHA || attempts >= 3 {
		_, e := s.DB.Exec(`UPDATE system_remote_copies SET state='failed',error='本地控制面备份已变化、缺失或传输尝试次数已用尽' WHERE id=? AND state='pending'`, id)
		return e
	}
	password, err := s.backupRemotePassword(remoteID)
	if err != nil {
		return err
	}
	res, err := s.DB.Exec(`UPDATE system_remote_copies SET state='running',attempts=attempts+1 WHERE id=? AND state='pending'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}
	var result RemoteBackupResult
	err = ex.Call(ctx, http.MethodPost, "/v1/remote-backups/sync", RemoteBackupRequest{CopyID: id, Remote: remote, Password: password, Kind: "system", System: &backup}, &result)
	if err != nil {
		message := err.Error()
		if password != "" {
			message = strings.ReplaceAll(message, password, "[已隐藏]")
		}
		if len(message) > 500 {
			message = message[:500]
		}
		attempts++
		state := "pending"
		next := now.Add(time.Duration(attempts) * 3 * time.Second).Unix()
		if attempts >= 3 {
			state = "failed"
			next = 0
		}
		_, e := s.DB.Exec(`UPDATE system_remote_copies SET state=?,next_attempt_at=?,error=? WHERE id=? AND state='running'`, state, next, message, id)
		return e
	}
	if result.Bytes != queuedBytes || result.SHA256 != queuedSHA || result.RemotePath == "" {
		_, e := s.DB.Exec(`UPDATE system_remote_copies SET state='failed',error='控制面远端核验结果与排队归档不一致' WHERE id=? AND state='running'`, id)
		return e
	}
	_, err = s.DB.Exec(`UPDATE system_remote_copies SET state='succeeded',remote_path=?,error='',completed_at=? WHERE id=? AND state='running'`, result.RemotePath, Now(), id)
	return err
}
