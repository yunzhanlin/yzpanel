//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func awaitImportPrecheck(t *testing.T, s *Service, id string) core.RecoveryImportPrecheck {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		v, e := s.importPrecheckStatus(id)
		if e != nil {
			t.Fatal(e)
		}
		if v.State != "running" {
			return v
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("precheck timeout")
	return core.RecoveryImportPrecheck{}
}
func precheckTargetFixture(t *testing.T, s *Service) *sql.DB {
	t.Helper()
	dir := filepath.Join(s.Config.SystemRoot, "var/lib/panel")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", filepath.Join(dir, "panel.db"))
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	if _, e = db.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE schema_migrations(version INTEGER); INSERT INTO schema_migrations VALUES(55); CREATE TABLE sites(id TEXT); CREATE TABLE mysql_servers(id TEXT); CREATE TABLE mysql_databases(id TEXT); CREATE TABLE mysql_accounts(id TEXT);"); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"jobs", "runtime_jobs", "mysql_jobs", "system_remote_copies", "mariadb_backup_jobs", "backup_collections", "recovery_exports"} {
		if _, e = db.Exec("CREATE TABLE " + name + "(state TEXT)"); e != nil {
			t.Fatal(e)
		}
	}
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		if e = os.Chmod(filepath.Join(dir, name), 0600); e != nil {
			t.Fatal(e)
		}
	}
	os.MkdirAll(filepath.Join(s.Config.SystemRoot, "etc"), 0755)
	os.WriteFile(filepath.Join(s.Config.SystemRoot, "etc/os-release"), []byte("ID=debian\nVERSION_ID=12\nPRETTY_NAME=Debian 12\n"), 0644)
	t.Cleanup(func() { db.Close() })
	return db
}
func precheckStatus(t *testing.T, v core.RecoveryImportPrecheck, code string) string {
	t.Helper()
	for _, c := range v.Checks {
		if c.Code == code {
			return c.Status
		}
	}
	t.Fatal("missing check", code)
	return ""
}
func TestRecoveryImportPrecheckAuthenticatedNoApplyAndWAL(t *testing.T) {
	s, v, password := uploadedRecoveryImportFixture(t)
	db := precheckTargetFixture(t, s)
	if _, e := s.startRecoveryImportStage(v.ID, password); e != nil {
		t.Fatal(e)
	}
	if done := awaitImportStage(t, s, v.ID); done.State != "verified" {
		t.Fatal(done)
	}
	w, e := s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	original, e := w.readStage(mustImportJournal(t, w))
	if e != nil {
		t.Fatal(e)
	}
	stageFile, e := os.Lstat(filepath.Join(w.path, "stage.json"))
	if e != nil {
		t.Fatal(e)
	}
	w.close()
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e != nil {
		t.Fatal(e)
	}
	done := awaitImportPrecheck(t, s, v.ID)
	if done.State != "complete" || done.DestinationApplied || done.ReadyToApply || !core.ValidRecoveryImportPrecheck(done) {
		t.Fatal(done)
	}
	if precheckStatus(t, done, "target_empty") != "pass" || precheckStatus(t, done, "target_jobs") != "pass" || precheckStatus(t, done, "schema") != "blocked" || precheckStatus(t, done, "restore_coordinator") != "blocked" {
		t.Fatal(done.Checks)
	}
	// Committed WAL adds a real business resource without checkpointing mainDB.
	if _, e = db.Exec("INSERT INTO sites VALUES('existing'); INSERT INTO jobs VALUES('running')"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e != nil {
		t.Fatal(e)
	}
	done = awaitImportPrecheck(t, s, v.ID)
	if done.State != "complete" || precheckStatus(t, done, "target_empty") != "blocked" || precheckStatus(t, done, "target_jobs") != "blocked" {
		t.Fatal(done)
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, "wrong-original-password-long"); e != nil {
		t.Fatal(e)
	}
	failed := awaitImportPrecheck(t, s, v.ID)
	if failed.State != "failed" || len(failed.Checks) != 0 || failed.CollectionID != "" {
		t.Fatal("cached success for wrong password", failed)
	}
	w, e = s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	after, e := w.readStage(mustImportJournal(t, w))
	if e != nil || after.Status != original.Status {
		t.Fatal("precheck modified stage", e)
	}
	actual, e := importStagedFiles(filepath.Join(w.path, "stage-work/staged"))
	if e != nil {
		t.Fatal(e)
	}
	for n, f := range original.Files {
		if actual[n] != f {
			t.Fatal("staged input changed", n)
		}
	}
	st, _ := os.Lstat(filepath.Join(w.path, "stage.json"))
	if st.Sys().(*syscall.Stat_t).Ino != stageFile.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("stage receipt rewritten")
	}
	var count int
	db.QueryRow("SELECT count(*) FROM sites").Scan(&count)
	if count != 1 {
		t.Fatal("target changed")
	}
}
func mustImportJournal(t *testing.T, w *recoveryImportWork) recoveryImportJournal {
	t.Helper()
	j, e := w.read()
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func TestRecoveryImportPrecheckOriginalInterruptedAndMaterialRefusal(t *testing.T) {
	s, v, password := uploadedRecoveryImportFixture(t)
	precheckTargetFixture(t, s)
	if _, e := s.startRecoveryImportStage(v.ID, password); e != nil {
		t.Fatal(e)
	}
	awaitImportStage(t, s, v.ID)
	w, e := s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	in := mustImportJournal(t, w)
	stage, e := w.readStage(in)
	if e != nil {
		t.Fatal(e)
	}
	j := recoveryImportPrecheckJournal{Format: "panel-recovery-import-precheck-v1", Status: core.RecoveryImportPrecheck{ID: v.ID, State: "running", UpdatedAt: core.Now()}, CipherSHA256: in.Status.SHA256, CipherIdentity: *in.Completed, Directory: w.identity, StagedDirectory: *stage.StagedDirectory, Files: stage.Files}
	if e = w.savePrecheck(j); e != nil {
		t.Fatal(e)
	}
	w.close()
	interrupted, e := s.importPrecheckStatus(v.ID)
	if e != nil || interrupted.State != "interrupted" {
		t.Fatal(interrupted, e)
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e != nil {
		t.Fatal(e)
	}
	if done := awaitImportPrecheck(t, s, v.ID); done.State != "complete" {
		t.Fatal(done)
	}
	w, e = s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(w.path, "stage-work/staged/control.pbackup")
	raw, _ := os.ReadFile(path)
	os.Rename(path, path+".retained")
	os.WriteFile(path, raw, 0600)
	w.close()
	if _, e = s.importPrecheckStatus(v.ID); e == nil {
		t.Fatal("replaced stage accepted")
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e == nil {
		t.Fatal("replaced stage reused")
	}
}
func TestRecoveryImportPrecheckTargetSymlinkAndOSFallback(t *testing.T) {
	s, v := recoveryImportFixture(t)
	_ = v
	db := precheckTargetFixture(t, s)
	_ = db
	os.Remove(filepath.Join(s.Config.SystemRoot, "etc/os-release"))
	os.MkdirAll(filepath.Join(s.Config.SystemRoot, "usr/lib"), 0755)
	os.WriteFile(filepath.Join(s.Config.SystemRoot, "usr/lib/os-release"), []byte("ID=debian\nVERSION_ID=13\nPRETTY_NAME=Debian 13\n"), 0644)
	os.Symlink("../usr/lib/os-release", filepath.Join(s.Config.SystemRoot, "etc/os-release"))
	id, ver, _, e := s.importPrecheckOS()
	if e != nil || id != "debian" || ver != "13" {
		t.Fatal(id, ver, e)
	}
	dir := filepath.Join(s.Config.SystemRoot, "var/lib/panel")
	os.Rename(dir, dir+"-original")
	os.Symlink(dir+"-original", dir)
	if _, e = s.importPrecheckTarget(context.Background()); e == nil {
		t.Fatal("target symlink followed")
	}
}
func TestRecoveryImportPrecheckJournalNoPassword(t *testing.T) {
	v := core.RecoveryImportPrecheck{ID: core.ID(), State: "failed", UpdatedAt: core.Now(), Error: "预检未完成"}
	raw, e := json.Marshal(v)
	if e != nil || !core.ValidRecoveryImportPrecheck(v) || len(raw) == 0 {
		t.Fatal(e)
	}
}

func TestRecoveryImportPrecheckSIGKILLKeepsOriginalMaterial(t *testing.T) {
	if os.Getenv("PANEL_PRECHECK_KILL_CHILD") == "1" {
		s := New(Config{SystemRoot: os.Getenv("PANEL_PRECHECK_KILL_ROOT")})
		id := os.Getenv("PANEL_PRECHECK_KILL_ID")
		w, e := s.openRecoveryImport(id, false)
		if e != nil {
			t.Fatal(e)
		}
		defer w.close()
		in := mustImportJournal(t, w)
		stage, e := w.readStage(in)
		if e != nil {
			t.Fatal(e)
		}
		lock, e := w.stageLock()
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Close()
		if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
			t.Fatal(e)
		}
		j := recoveryImportPrecheckJournal{Format: "panel-recovery-import-precheck-v1", Status: core.RecoveryImportPrecheck{ID: id, State: "running", UpdatedAt: core.Now()}, CipherSHA256: in.Status.SHA256, CipherIdentity: *in.Completed, Directory: w.identity, StagedDirectory: *stage.StagedDirectory, Files: stage.Files}
		if e = w.savePrecheck(j); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(os.Getenv("PANEL_PRECHECK_KILL_READY"), []byte("running"), 0600); e != nil {
			t.Fatal(e)
		}
		select {}
	}
	s, v, password := uploadedRecoveryImportFixture(t)
	precheckTargetFixture(t, s)
	if _, e := s.startRecoveryImportStage(v.ID, password); e != nil {
		t.Fatal(e)
	}
	awaitImportStage(t, s, v.ID)
	w, e := s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	in := mustImportJournal(t, w)
	stage, e := w.readStage(in)
	if e != nil {
		t.Fatal(e)
	}
	sourceDir := w.identity
	w.close()
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryImportPrecheckSIGKILLKeepsOriginalMaterial$")
	cmd.Env = append(os.Environ(), "PANEL_PRECHECK_KILL_CHILD=1", "PANEL_PRECHECK_KILL_ROOT="+s.Config.SystemRoot, "PANEL_PRECHECK_KILL_ID="+v.ID, "PANEL_PRECHECK_KILL_READY="+ready)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, e = os.Stat(ready); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	active, e := s.importPrecheckStatus(v.ID)
	if e != nil || active.State != "running" {
		t.Fatal(active, e)
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e == nil {
		t.Fatal("live precheck duplicated")
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	cmd.Wait()
	interrupted, e := s.importPrecheckStatus(v.ID)
	if e != nil || interrupted.State != "interrupted" {
		t.Fatal(interrupted, e)
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e != nil {
		t.Fatal(e)
	}
	if done := awaitImportPrecheck(t, s, v.ID); done.State != "complete" {
		t.Fatal(done)
	}
	w, e = s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	defer w.close()
	after := mustImportJournal(t, w)
	files, e := importStagedFiles(filepath.Join(w.path, "stage-work/staged"))
	if e != nil || w.identity != sourceDir || *after.Completed != *in.Completed {
		t.Fatal("original source replaced", e)
	}
	for n, b := range stage.Files {
		if files[n] != b {
			t.Fatal(n)
		}
	}
}

func TestRecoveryImportPrecheckCipherReplacementRefused(t *testing.T) {
	s, v, password := uploadedRecoveryImportFixture(t)
	precheckTargetFixture(t, s)
	if _, e := s.startRecoveryImportStage(v.ID, password); e != nil {
		t.Fatal(e)
	}
	awaitImportStage(t, s, v.ID)
	if _, e := s.startRecoveryImportPrecheck(v.ID, password); e != nil {
		t.Fatal(e)
	}
	awaitImportPrecheck(t, s, v.ID)
	w, e := s.openRecoveryImport(v.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(w.path, "collection.prset.age")
	raw, _ := os.ReadFile(path)
	os.Rename(path, path+".retained")
	os.WriteFile(path, raw, 0600)
	w.close()
	if _, e = s.importPrecheckStatus(v.ID); e == nil {
		t.Fatal("same bytes replacement accepted")
	}
	if _, e = s.startRecoveryImportPrecheck(v.ID, password); e == nil {
		t.Fatal("same bytes replacement reused")
	}
}

func TestRecoveryImportPrecheckSystemNginxExactPackageAndBinary(t *testing.T) {
	r := core.RecoveryRuntime{ID: "nginx-system", Family: "nginx", Version: "1.22.1-9+deb12u10", Architecture: runtime.GOARCH}
	for _, kind := range []string{"valid", "wrong_package", "wrong_binary", "not_installed", "wrong_family", "wrong_arch", "command_failure"} {
		t.Run(kind, func(t *testing.T) {
			input := r
			if kind == "wrong_family" {
				input.Family = "php"
			}
			if kind == "wrong_arch" {
				input.Architecture = "other"
			}
			calls := 0
			run := func(ctx context.Context, name string, args ...string) (string, error) {
				calls++
				switch name {
				case "/usr/bin/dpkg-query":
					if strings.Join(args, "|") != "-W|-f=${db:Status-Status}\t${Version}|nginx" {
						t.Fatal(args)
					}
					if kind == "command_failure" {
						return "", fmt.Errorf("not available")
					}
					if kind == "wrong_package" {
						return "installed\t1.22.1-9+deb12u9", nil
					}
					if kind == "not_installed" {
						return "config-files\t" + r.Version, nil
					}
					return "installed\t" + r.Version, nil
				case "/usr/sbin/nginx":
					if strings.Join(args, "|") != "-v" {
						t.Fatal(args)
					}
					if kind == "wrong_binary" {
						return "nginx version: nginx/1.24.0", nil
					}
					return "nginx version: nginx/1.22.1\n", nil
				default:
					t.Fatal(name)
					return "", nil
				}
			}
			e := verifyRecoverySystemNginx(context.Background(), input, run)
			if (e == nil) != (kind == "valid") {
				t.Fatal(kind, e)
			}
			if kind == "valid" && calls != 2 {
				t.Fatal(calls)
			}
		})
	}
}
