package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func systemCopyFixture(t *testing.T) (*Store, BackupRemote, SystemBackup) {
	t.Helper()
	s := testStore(t)
	s.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	r, err := s.SaveBackupRemote("", BackupRemoteInput{Name: "system dav", BaseURL: "http://127.0.0.1:19274/dav", Username: "panel", Password: "system-remote-secret", Enabled: true}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	b := SystemBackup{ID: ID(), Format: "panel-backup-v1", Bytes: 42, SHA256: Hash("encrypted-control-archive"), Files: 2, Schema: 52, Arch: "amd64", CreatedAt: Now()}
	if err = s.RecordSystemBackup(b, "admin"); err != nil {
		t.Fatal(err)
	}
	return s, r, b
}

func systemCopyExecutor(t *testing.T, backup SystemBackup, response func() (*http.Response, error), calls *int) *ExecutorClient {
	t.Helper()
	return &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		*calls++
		var request RemoteBackupRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.Kind != "system" || request.System == nil || *request.System != backup || request.Database != nil || request.Site != nil || request.MariaDB != nil || request.Password != "system-remote-secret" {
			t.Fatal("encrypted artifact identity changed or mixed artifact fields")
		}
		return response()
	})}}
}

func copyResponse(value RemoteBackupResult) *http.Response {
	raw, _ := json.Marshal(value)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw))), Header: make(http.Header)}
}

func TestSystemRemoteCopyIdentityCompletionAndRestart(t *testing.T) {
	for _, kind := range []string{"normal", "restart_running", "changed_artifact", "disabled_remote", "wrong_digest", "wrong_bytes", "empty_path"} {
		t.Run(kind, func(t *testing.T) {
			s, r, b := systemCopyFixture(t)
			queued, err := s.QueueRemoteCopy(r.ID, "system", b.ID, "admin")
			if err != nil || queued.ArtifactKind != "system" || queued.Bytes != b.Bytes || queued.SHA256 != b.SHA256 {
				t.Fatalf("queue=%+v error=%v", queued, err)
			}
			replay, err := s.QueueRemoteCopy(r.ID, "system", b.ID, "admin")
			if err != nil || replay.ID != queued.ID {
				t.Fatal("queue replay allocated a different transfer")
			}
			calls := 0
			result := RemoteBackupResult{RemotePath: "/system/" + b.ID + "/" + b.ID + ".pbackup", Bytes: b.Bytes, SHA256: b.SHA256}
			switch kind {
			case "restart_running":
				if _, err = s.DB.Exec(`UPDATE system_remote_copies SET state='running',attempts=1 WHERE id=?`, queued.ID); err != nil {
					t.Fatal(err)
				}
				if err = s.migrateRemoteBackups(); err != nil {
					t.Fatal(err)
				}
				copy, err := s.RemoteCopy(r.ID, "system", b.ID)
				if err != nil || copy.ID != queued.ID || copy.State != "pending" || copy.Attempts != 1 {
					t.Fatal("startup lost interrupted transfer identity")
				}
			case "changed_artifact":
				if _, err = s.DB.Exec(`UPDATE system_backups SET sha256=? WHERE id=?`, Hash("changed"), b.ID); err != nil {
					t.Fatal(err)
				}
			case "disabled_remote":
				if _, err = s.DB.Exec(`UPDATE backup_remotes SET enabled=0 WHERE id=?`, r.ID); err != nil {
					t.Fatal(err)
				}
			case "wrong_digest":
				result.SHA256 = Hash("wrong remote bytes")
			case "wrong_bytes":
				result.Bytes++
			case "empty_path":
				result.RemotePath = ""
			}
			ex := systemCopyExecutor(t, b, func() (*http.Response, error) { return copyResponse(result), nil }, &calls)
			if err = s.executeSystemRemoteBackupCopy(t.Context(), ex, time.Now()); err != nil {
				t.Fatal(err)
			}
			done, err := s.RemoteCopy(r.ID, "system", b.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := "succeeded"
			wantedCalls := 1
			if kind == "changed_artifact" {
				want = "failed"
				wantedCalls = 0
			}
			if kind == "disabled_remote" {
				want = "pending"
				wantedCalls = 0
			}
			if strings.HasPrefix(kind, "wrong_") || kind == "empty_path" {
				want = "failed"
			}
			if done.ID != queued.ID || done.State != want || calls != wantedCalls || done.SHA256 != b.SHA256 || done.Bytes != b.Bytes {
				t.Fatalf("done=%+v calls=%d", done, calls)
			}
			if kind == "restart_running" && done.Attempts != 2 {
				t.Fatal("restart erased prior attempt")
			}
			copies, err := s.RemoteCopies()
			if err != nil || len(copies) != 1 || copies[0].ID != queued.ID {
				t.Fatal("system copy missing from common history")
			}
			if _, err = s.QueueRemoteCopy(r.ID, "site", b.ID, "admin"); err == nil {
				t.Fatal("system artifact accepted as website")
			}
		})
	}
}

func TestSystemRemoteCopyRetryPolicyAndFailureNotification(t *testing.T) {
	s, r, b := systemCopyFixture(t)
	queued, err := s.QueueRemoteCopy(r.ID, "system", b.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	ex := systemCopyExecutor(t, b, func() (*http.Response, error) {
		return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(`{"error":"remote failed system-remote-secret"}`)), Header: make(http.Header)}, nil
	}, &calls)
	base := time.Now()
	for i := 0; i < 3; i++ {
		if err = s.executeSystemRemoteBackupCopy(t.Context(), ex, base.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	done, err := s.RemoteCopy(r.ID, "system", b.ID)
	if err != nil || done.State != "failed" || done.Attempts != 3 || calls != 3 || strings.Contains(done.Error, "system-remote-secret") {
		t.Fatalf("failure policy=%+v calls=%d error=%v", done, calls, err)
	}
	if err = s.executeSystemRemoteBackupCopy(t.Context(), ex, base.Add(5*time.Minute)); err != nil || calls != 3 {
		t.Fatal("terminal failure retried automatically")
	}
	retry, err := s.QueueRemoteCopy(r.ID, "system", b.ID, "admin")
	if err != nil || retry.ID != queued.ID || retry.State != "pending" || retry.Attempts != 0 {
		t.Fatal("manual retry lost original transfer identity")
	}
	var count int
	var message string
	if err = s.DB.QueryRow(`SELECT count(*),max(message) FROM notifications WHERE source='system_remote_copy' AND source_id=?`, queued.ID).Scan(&count, &message); err != nil || count != 1 || strings.Contains(message, "system-remote-secret") {
		t.Fatal("failure notification missing or contains secret")
	}
	if _, err = s.DB.Exec(`UPDATE system_remote_copies SET state='running',attempts=3 WHERE id=?`, queued.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.migrateRemoteBackups(); err != nil {
		t.Fatal(err)
	}
	if err = s.executeSystemRemoteBackupCopy(t.Context(), ex, base.Add(6*time.Minute)); err != nil || calls != 3 {
		t.Fatal("restart performed a fourth attempt")
	}
}

func TestSystemRemoteCopyMergedHistoryKeepsNewestMetadata(t *testing.T) {
	s, r, b := systemCopyFixture(t)
	copy, err := s.QueueRemoteCopy(r.ID, "system", b.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 501; i++ {
		if _, err = tx.Exec(`INSERT INTO backup_remote_copies(id,remote_id,artifact_kind,artifact_id,bytes,sha256,state,created_at) VALUES(?,?,'site',?,1,?,'succeeded','2020-01-01T00:00:00Z')`, ID(), r.ID, ID(), Hash("old-site-copy")); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	copies, err := s.RemoteCopies()
	if err != nil || len(copies) != 500 || copies[0].ID != copy.ID || copies[0].ArtifactKind != "system" {
		t.Fatal("recent metadata omitted behind older website history")
	}
}
