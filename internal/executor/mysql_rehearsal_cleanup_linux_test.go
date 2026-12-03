//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func rehearsalCleanupFixture(t *testing.T) (string, mysqlRehearsalCleanupFS, mysqlRehearsalRequest, mysqlRehearsalPlan, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux cleanup fixture required")
	}
	parent := privateFixtureDir(t)
	os.Chmod(parent, 0700)
	fs := mysqlRehearsalCleanupFS{public: filepath.Join(parent, "public"), private: filepath.Join(parent, "public/private")}
	if e := os.MkdirAll(fs.private, 0700); e != nil {
		t.Fatal(e)
	}
	in := rehearsalTestRequest()
	p, _ := planMySQLRehearsal(in)
	state := filepath.Join(fs.private, p.Name)
	if e := os.MkdirAll(state+"/data", 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"a.txt", "data/b.txt", "data/c.txt"} {
		if e := os.WriteFile(filepath.Join(state, name), []byte("owned "+name), 0600); e != nil {
			t.Fatal(e)
		}
		os.Chown(filepath.Join(state, name), 65534, 65534)
	}
	os.Chown(state+"/data", 65534, 65534)
	os.Chown(state, 65534, 65534)
	if e := os.Symlink("private/"+p.Name, filepath.Join(fs.public, p.Name)); e != nil {
		t.Fatal(e)
	}
	pin, e := captureMySQLRehearsalState(fs, p, 65534)
	if e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(parent, "registry")
	lock, e := lockMySQLRehearsalAdmission(base, true)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
	dir, e := mysqlRehearsalDirectory(base, in.AttemptID)
	if e != nil {
		t.Fatal(e)
	}
	lock, e = mysqlRehearsalLock(dir)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
	password := core.ID() + core.ID()
	cnf := "[client]\nprotocol=SOCKET\nuser=root\npassword=" + password + "\nsocket=" + p.Socket + "\n"
	if e = atomicWrite(filepath.Join(dir, "root.cnf"), []byte(cnf), 0600); e != nil {
		t.Fatal(e)
	}
	rec := mysqlRehearsalRecord{Format: 1, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: strings.Repeat("a", 64), CredentialSHA256: core.Hash(password), Phase: "stopped", CreatedAt: core.Now(), UpdatedAt: core.Now(), StateIdentity: &pin}
	if e = writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
		t.Fatal(e)
	}
	return base, fs, in, p, dir
}

func TestMySQLRehearsalCleanupInterruptedBoundaries(t *testing.T) {
	for _, point := range []string{"after-quarantine-rename", "after-entry-remove", "before-cleanup-complete"} {
		t.Run(point, func(t *testing.T) {
			base, fs, in, p, dir := rehearsalCleanupFixture(t)
			record, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			stopped := false
			_, e := cleanupMySQLRehearsalFS(t.Context(), base, fs, in, func(step string) error {
				if step == point && !stopped {
					stopped = true
					return errors.New("private interrupted checkpoint")
				}
				return nil
			})
			if e == nil || !stopped {
				t.Fatal("boundary not interrupted", e)
			}
			c, e := cleanupMySQLRehearsalFS(t.Context(), base, fs, in, nil)
			if e != nil || c.Phase != "completed" {
				t.Fatal("original cleanup did not resume", c.Phase, e)
			}
			if e = validateMySQLRehearsalCleanupAbsent(fs, p, dir, c); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			if string(record) != string(after) {
				t.Fatal("original stop record rewritten")
			}
			marker, _ := os.ReadFile(filepath.Join(dir, "cleanup.json"))
			c, e = cleanupMySQLRehearsalFS(t.Context(), base, fs, in, nil)
			again, _ := os.ReadFile(filepath.Join(dir, "cleanup.json"))
			if e != nil || c.Phase != "completed" || string(marker) != string(again) {
				t.Fatal("completed cleanup not read-only", e)
			}
		})
	}
}

func TestMySQLRehearsalCleanupRejectsForeignChanges(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "replacement_root", "changed_file", "new_file", "foreign_alias", "unknown_pin"} {
		t.Run(kind, func(t *testing.T) {
			base, fs, in, p, dir := rehearsalCleanupFixture(t)
			state := filepath.Join(fs.private, p.Name)
			sentinel := filepath.Join(fs.public, "unrelated")
			os.WriteFile(sentinel, []byte("keep"), 0600)
			if kind == "symlink" {
				os.Symlink(sentinel, state+"/data/link")
			}
			if kind == "hardlink" {
				os.Link(state+"/data/b.txt", state+"/data/hard")
			}
			if kind == "unknown_pin" {
				rec, e := readMySQLRehearsal(dir, in)
				if e != nil {
					t.Fatal(e)
				}
				rec.StateIdentity = nil
				writeJSON(filepath.Join(dir, "record.json"), rec)
			}
			if kind != "symlink" && kind != "hardlink" && kind != "unknown_pin" {
				_, e := cleanupMySQLRehearsalFS(t.Context(), base, fs, in, func(step string) error {
					if step == "after-quarantine-rename" {
						return errors.New("owned rename before observation")
					}
					return nil
				})
				if e == nil {
					t.Fatal("rename checkpoint not retained")
				}
				state = filepath.Join(fs.private, rehearsalCleanupName(in))
				switch kind {
				case "replacement_root":
					os.Rename(state, state+".original")
					os.Mkdir(state, 0700)
					os.Chown(state, 65534, 65534)
				case "changed_file":
					os.WriteFile(state+"/data/b.txt", []byte("administrator changed"), 0600)
				case "new_file":
					os.WriteFile(state+"/new-file", []byte("unknown"), 0600)
					os.Chown(state+"/new-file", 65534, 65534)
				case "foreign_alias":
					os.Remove(filepath.Join(fs.public, p.Name))
					os.Symlink(sentinel, filepath.Join(fs.public, p.Name))
				}
			}
			if _, e := cleanupMySQLRehearsalFS(t.Context(), base, fs, in, nil); e == nil {
				t.Fatal("foreign cleanup state accepted", kind)
			}
			if b, e := os.ReadFile(sentinel); e != nil || string(b) != "keep" {
				t.Fatal("outside sentinel changed", e)
			}
			if _, e := os.Lstat(filepath.Join(dir, "root.cnf")); e != nil {
				t.Fatal("private credential removed on rejection", e)
			}
		})
	}
}

func TestMySQLRehearsalCleanupRejectsSameDeviceBindMount(t *testing.T) {
	if os.Getenv("PANEL_REHEARSAL_BIND_MOUNT_QA") != "private-m398-namespace" {
		t.Skip("explicit private Linux QA mount namespace required")
	}
	self, e := os.Readlink("/proc/self/ns/mnt")
	if e != nil {
		t.Fatal(e)
	}
	init, e := os.Readlink("/proc/1/ns/mnt")
	if e != nil || self == init {
		t.Fatal("must not mount in the host service-manager namespace", e)
	}
	base, fs, in, p, dir := rehearsalCleanupFixture(t)
	target := filepath.Join(fs.private, p.Name, "data/mounted")
	outside := filepath.Join(fs.public, "other-data")
	if e = os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	os.Chown(target, 65534, 65534)
	if e = os.Mkdir(outside, 0700); e != nil {
		t.Fatal(e)
	}
	os.Chown(outside, 65534, 65534)
	sentinel := filepath.Join(outside, "keep.txt")
	if e = os.WriteFile(sentinel, []byte("another owned resource"), 0600); e != nil {
		t.Fatal(e)
	}
	os.Chown(sentinel, 65534, 65534)
	if e = syscall.Mount(outside, target, "", syscall.MS_BIND, ""); e != nil {
		t.Fatal("private same-device bind mount", e)
	}
	defer func() {
		if e := syscall.Unmount(target, 0); e != nil {
			t.Error("private fixture unmount", e)
		}
	}()
	a, _ := os.Stat(outside)
	b, _ := os.Stat(target)
	if a.Sys().(*syscall.Stat_t).Dev != b.Sys().(*syscall.Stat_t).Dev {
		t.Fatal("fixture is not a same-device mount")
	}
	before, _ := os.ReadFile(filepath.Join(dir, "record.json"))
	if _, e = cleanupMySQLRehearsalFS(t.Context(), base, fs, in, nil); e == nil || !errors.Is(e, syscall.EXDEV) {
		t.Fatal("same-device mount not rejected by kernel NO_XDEV", e)
	}
	if raw, e := os.ReadFile(sentinel); e != nil || string(raw) != "another owned resource" {
		t.Fatal("mounted resource changed", e)
	}
	if _, e = os.Lstat(filepath.Join(dir, "cleanup.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("mount rejection published cleanup intent", e)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "record.json"))
	if string(before) != string(after) {
		t.Fatal("original intent rewritten")
	}
}

func TestMySQLRehearsalCleanupPendingRetainsGlobalSlot(t *testing.T) {
	base, fs, in, _, _ := rehearsalCleanupFixture(t)
	if _, e := cleanupMySQLRehearsalFS(t.Context(), base, fs, in, func(step string) error {
		if step == "after-quarantine-rename" {
			return errors.New("private pending cleanup")
		}
		return nil
	}); e == nil {
		t.Fatal("no pending cleanup")
	}
	records, e := readMySQLRehearsalRegistry(base)
	if e != nil || len(records) != 1 || records[0].cleanupPhase != "prepared" {
		t.Fatal("pending cleanup registration lost", e)
	}
	if e = checkMySQLRehearsalSlot(records, map[string]bool{}, core.ID()); e == nil {
		t.Fatal("stopped unit with unfinished cleanup released the global slot")
	}
	if _, e = cleanupMySQLRehearsalFS(t.Context(), base, fs, in, nil); e != nil {
		t.Fatal(e)
	}
	records, e = readMySQLRehearsalRegistry(base)
	if e != nil {
		t.Fatal(e)
	}
	if e = checkMySQLRehearsalSlot(records, map[string]bool{}, core.ID()); e != nil {
		t.Fatal("completed cleanup did not release its slot", e)
	}
}

// Only this source-test process may pause itself. No production API, request or
// CLI flag accepts fault injection. The parent kills the verified child handle.
func TestMySQLRehearsalCleanupActualHelper(t *testing.T) {
	path := os.Getenv("PANEL_REHEARSAL_CLEANUP_CHILD_INPUT")
	if path == "" {
		t.Skip("private own QA helper only")
	}
	if os.Geteuid() != 0 || filepath.Dir(filepath.Dir(path)) != "/var/lib/panel-m333-qa/m398-rehearsals-v1" || filepath.Base(path) != "qa-cleanup-input.json" {
		t.Fatal("unbound private cleanup helper")
	}
	var in struct {
		Request mysqlRehearsalRequest `json:"request"`
		Point   string                `json:"point"`
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &in) != nil {
		t.Fatal(e)
	}
	base := filepath.Dir(filepath.Dir(path))
	fired := false
	c, e := cleanupMySQLRehearsalAt(t.Context(), base, in.Request, func(step string) error {
		if step == in.Point && !fired {
			fired = true
			return syscall.Kill(os.Getpid(), syscall.SIGSTOP)
		}
		return nil
	})
	if e != nil || c.Phase != "completed" {
		t.Fatal(c.Phase, e)
	}
}

func TestMySQLRehearsalCleanupActualDualVersionRecovery(t *testing.T) {
	base := os.Getenv("PANEL_MYSQL_CLEANUP_QA_ROOT")
	if base == "" {
		t.Skip("explicit own Debian12 real cleanup required")
	}
	q := "/var/lib/panel-m333-qa"
	host, _ := os.Hostname()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || base != q+"/m398-rehearsals-v1" {
		t.Fatal("unbound actual cleanup host")
	}
	if _, e := os.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("evidence root already exists; no producer replay")
	}
	var source struct {
		Cases  []actualMySQLBackupCase `json:"cases"`
		Passed bool                    `json:"passed"`
	}
	raw, e := os.ReadFile(q + "/m395-real-backups-v1/actual-result.json")
	if e != nil || json.Unmarshal(raw, &source) != nil || !source.Passed {
		t.Fatal("original archive evidence", e)
	}
	var servers []struct {
		Server core.DatabaseServer `json:"server"`
	}
	raw, e = os.ReadFile(q + "/m395-actual-sources.private.json")
	if e != nil || json.Unmarshal(raw, &servers) != nil {
		t.Fatal(e)
	}
	report := struct {
		StartedAt  string           `json:"started_at"`
		FinishedAt string           `json:"finished_at"`
		Cases      []map[string]any `json:"cases"`
		Passed     bool             `json:"passed"`
	}{StartedAt: core.Now(), Cases: []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(base+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report.FinishedAt = core.Now(); report.Passed = !t.Failed(); persist() }()
	for _, c := range source.Cases {
		if c.Mode != core.MySQLSnapshotReadLock {
			continue
		}
		t.Run(c.ReleaseID, func(t *testing.T) {
			var server core.DatabaseServer
			for _, s := range servers {
				if s.Server.ID == c.Backup.ServerID {
					server = s.Server
				}
			}
			in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: server, Database: c.Database, Backup: c.Backup}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(base, in.AttemptID)
			item := map[string]any{"request": in, "unit": p.Unit, "state_directory": p.State, "original_SQL_changed": false}
			report.Cases = append(report.Cases, item)
			persist()
			ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
			defer cancel()
			rec, e := importMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
			item["validated_record"] = rec
			persist()
			if e != nil {
				t.Fatal(e)
			}
			if rec.StateIdentity == nil || rec.Validation == nil || rec.Phase != "validated" {
				t.Fatal("no native state ownership or actual data proof")
			}
			if c.ReleaseID == "mysql-8.4.11" {
				live, e := observeMySQLRehearsal(ctx, p, rec)
				if e != nil || live.PID != rec.PID {
					t.Fatal("private failure target changed", e)
				}
				if e = syscall.Kill(rec.PID, syscall.SIGKILL); e != nil {
					t.Fatal(e)
				}
				deadline := time.Now().Add(10 * time.Second)
				for {
					props, e := mysqlRehearsalProperties(ctx, p)
					if e != nil {
						t.Fatal(e)
					}
					if props["ActiveState"] == "failed" && props["MainPID"] == "0" && props["ControlPID"] == "0" {
						item["actual_terminal_failure_before_cleanup"] = props
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("original private failure not terminal")
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			if e = stopMySQLRehearsalAt(ctx, base, in); e != nil {
				t.Fatal(e)
			}
			record, e := os.ReadFile(filepath.Join(dir, "record.json"))
			if e != nil {
				t.Fatal(e)
			}
			item["original_stopped_record_SHA256"] = core.Hash(string(record))
			if e = stopMySQLRehearsalAt(ctx, base, in); e != nil {
				t.Fatal(e)
			}
			same, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			if string(same) != string(record) {
				t.Fatal("idempotent stop changed frozen cleanup source")
			}
			point := "after-quarantine-rename"
			if c.ReleaseID == "mysql-8.4.11" {
				point = "after-entry-remove"
			}
			input := filepath.Join(dir, "qa-cleanup-input.json")
			if e = writeJSON(input, map[string]any{"request": in, "point": point}); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMySQLRehearsalCleanupActualHelper$", "-test.count=1", "-test.timeout=120s")
			cmd.Env = append(os.Environ(), "PANEL_REHEARSAL_CLEANUP_CHILD_INPUT="+input)
			log, e := os.OpenFile(filepath.Join(dir, "qa-cleanup-child.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			child := cmd.Process.Pid
			start, e := moduleProcessStart("/proc", child)
			if e != nil {
				t.Fatal(e)
			}
			deadline := time.Now().Add(90 * time.Second)
			for {
				raw, e := os.ReadFile("/proc/" + strconv.Itoa(child) + "/stat")
				if e != nil {
					t.Fatal(e)
				}
				f := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+2:]))
				if len(f) > 0 && f[0] == "T" {
					break
				}
				if len(f) > 0 && (f[0] == "Z" || f[0] == "X") {
					err := cmd.Wait()
					t.Fatal("original cleanup child is terminal before the boundary; inspect its retained log", err)
				}
				if time.Now().After(deadline) {
					cmd.Process.Kill()
					cmd.Wait()
					t.Fatal("cleanup child did not reach original boundary; inspect log without resubmission")
				}
				time.Sleep(100 * time.Millisecond)
			}
			got, e := moduleProcessStart("/proc", child)
			if e != nil || got != start {
				t.Fatal("private cleanup producer generation changed", e)
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e = cmd.Wait(); e == nil {
				t.Fatal("private cleanup producer did not actually die")
			}
			item["cleanup_producer_SIGKILL"] = map[string]any{"PID": child, "start_ticks": start, "boundary": point}
			stopped, e := readMySQLRehearsal(dir, in)
			if e != nil {
				t.Fatal(e)
			}
			pending, e := readMySQLRehearsalCleanup(dir, stopped)
			if e != nil {
				t.Fatal(e)
			}
			item["interrupted_cleanup"] = pending
			refs, e := mysqlRehearsalReferencesAt(ctx, base, in.Server.ReleaseID)
			if e != nil || len(refs) != 1 || !strings.HasPrefix(refs[0].State, "cleanup_") {
				t.Fatal("interrupted cleanup lost its runtime reference", refs, e)
			}
			done, e := cleanupMySQLRehearsalAt(ctx, base, in, nil)
			item["completed_cleanup"] = done
			persist()
			if e != nil || done.Phase != "completed" {
				t.Fatal("same original cleanup did not recover", e)
			}
			if e = validateMySQLRehearsalCleanupAbsent(mysqlRehearsalNativeFS(), p, dir, done); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			if string(after) != string(record) {
				t.Fatal("original record rewritten")
			}
			marker, _ := os.ReadFile(filepath.Join(dir, "cleanup.json"))
			if _, e = cleanupMySQLRehearsalAt(ctx, base, in, nil); e != nil {
				t.Fatal(e)
			}
			again, _ := os.ReadFile(filepath.Join(dir, "cleanup.json"))
			if string(marker) != string(again) {
				t.Fatal("completed cleanup rewritten on replay")
			}
			refs, e = mysqlRehearsalReferencesAt(ctx, base, in.Server.ReleaseID)
			if e != nil || len(refs) != 0 {
				t.Fatal("completed cleanup reference not released", refs, e)
			}
			item["state_and_alias_and_credential_absent"] = true
			item["original_record_unchanged"] = true
			item["completed_replay_readonly"] = true
			item["runtime_reference_held_during_cleanup_and_released_after"] = true
			persist()
		})
	}
	if len(report.Cases) != 2 {
		t.Fatal("two exact versions not checked")
	}
}
