//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func maintenanceAuthorityFixture(t *testing.T, phase string) (mysqlMaintenanceAuthorityFS, mysqlOverwriteJournal) {
	return maintenanceAuthorityFixtureWithRuntime(t, phase, nil)
}

func maintenanceAuthorityFixtureWithRuntime(t *testing.T, phase string, rt *core.DatabaseRestoreRuntime) (mysqlMaintenanceAuthorityFS, mysqlOverwriteJournal) {
	t.Helper()
	base, j := restoreGuardFixtureWithRuntime(t, rt)
	fs := mysqlMaintenanceAuthorityFS{State: base + "/state", Jobs: base + "/jobs", Guards: base + "/guards", Overwrites: base, Config: base + "/config", Backups: base + "/backups"}
	for _, d := range []string{fs.State, fs.Jobs, fs.Guards, fs.Config, fs.Backups, filepath.Join(fs.Config, j.Operation.Server.ID), filepath.Join(fs.Config, j.Operation.Server.ID, "databases"), filepath.Join(fs.Backups, j.Operation.Server.ID)} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Chmod(filepath.Join(fs.Config, j.Operation.Server.ID), 0750); e != nil {
		t.Fatal(e)
	}
	j.Operation.Server.Status = "running"
	selected := []byte("-- selected fixture\nSELECT 1;\n")
	j.Operation.Backup.Bytes = int64(len(selected))
	j.Operation.Backup.SHA256 = core.Hash(string(selected))
	j.Restore.Plan.Operation = j.Operation
	j.Restore.Plan.Request.Server = j.Operation.Server
	j.Restore.Plan.Request.Backup = j.Operation.Backup
	j.Restore.Plan.Binding = restoreRehearsalPlanBinding(j.Restore.Plan)
	j.Restore.Validation = &mysqlRehearsalValidation{Version: "8.0.46", Database: j.Operation.Database.Name, CharacterSet: "latin1", Collation: "latin1_swedish_ci", RowSum: core.Hash("private rows"), DefinitionSHA256: core.Hash("private DDL")}
	before := []byte("-- before fixture\nSELECT 0;\n")
	j.Before = mysqlFingerprint{Sum: core.Hash("before"), Rows: 0}
	j.Imported = mysqlFingerprint{Sum: core.Hash("imported"), Rows: 0}
	j.Backup = core.DatabaseBackup{ID: j.Operation.JobID, ServerID: j.Operation.Server.ID, DatabaseID: j.Operation.Database.ID, Version: "8.0.46", Bytes: int64(len(before)), SHA256: core.Hash(string(before))}
	j.Phase = phase
	if !validOverwriteJournal(j) {
		t.Fatal("invalid authority guard fixture")
	}
	if e := writeJSON(filepath.Join(fs.Overwrites, j.Operation.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	job := mysqlJob{Operation: j.Operation, Result: core.DatabaseResult{State: "succeeded", DatabaseStatus: "ready", Backup: j.Backup}}
	db := j.Operation.Database
	if phase == "rolled_back" {
		db = *j.Operation.PreviousDatabase
		job.Result.State = "failed"
		job.Result.Error = "original rollback result"
	}
	if e := writeJSON(filepath.Join(fs.Jobs, j.Operation.JobID+".json"), job); e != nil {
		t.Fatal(e)
	}
	m := mysqlManifest{Server: j.Operation.Server, Ready: true}
	m.Server.Status = "creating"
	for path, value := range map[string]any{filepath.Join(fs.Config, j.Operation.Server.ID, "instance.json"): m, filepath.Join(fs.Config, j.Operation.Server.ID, "databases", db.ID+".json"): db, filepath.Join(fs.Backups, j.Operation.Server.ID, j.Operation.Backup.ID+".json"): j.Operation.Backup, filepath.Join(fs.Backups, j.Operation.Server.ID, j.Backup.ID+".json"): j.Backup} {
		if e := writeJSON(path, value); e != nil {
			t.Fatal(e)
		}
	}
	for path, data := range map[string][]byte{filepath.Join(fs.State, "runtime-lifecycle.lock"): nil, filepath.Join(fs.Jobs, j.Operation.Server.ID+".lock"): nil, filepath.Join(fs.Backups, j.Operation.Server.ID, j.Operation.Backup.ID+".sql"): selected, filepath.Join(fs.Backups, j.Operation.Server.ID, j.Backup.ID+".sql"): before} {
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return fs, j
}

func TestMySQLMaintenanceManagedAuthorityStableDecision(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back"} {
		t.Run(phase, func(t *testing.T) {
			fs, j := maintenanceAuthorityFixture(t, phase)
			before, e := readMySQLMaintenanceAuthorityAt(fs, j.Operation)
			if e != nil {
				t.Fatal(e)
			}
			want := "committed"
			if phase == "rolled_back" {
				want = "original_restored"
			}
			if before.Decision.Outcome != want || before.Decision.Revision != before.Database.Revision || before.Instance.Server.Status != "creating" {
				t.Fatal("wrong durable data decision")
			}
			jobPath := filepath.Join(fs.Jobs, j.Operation.JobID+".json")
			var job mysqlJob
			if e = mysqlMaintenancePrivateJSON(fs.Jobs, j.Operation.JobID+".json", 2<<20, &job); e != nil {
				t.Fatal(e)
			}
			job.Result.Steps = append(job.Result.Steps, core.Step{Time: core.Now(), Message: "late original result observation"})
			if e = writeJSON(jobPath, job); e != nil {
				t.Fatal(e)
			}
			again, e := readMySQLMaintenanceAuthorityAt(fs, j.Operation)
			if e != nil || again.Binding != before.Binding {
				t.Fatal("non-authoritative observation changed data receipt", e)
			}
			files, e := holdMySQLMaintenanceArchives(context.Background(), fs.Backups, again)
			if e != nil || len(files) != 2 {
				t.Fatal("original archives not bound", e)
			}
			for _, f := range files {
				f.Close()
			}
		})
	}
}

func TestMySQLMaintenanceManagedAuthorityRejectsChangedDecision(t *testing.T) {
	for _, kind := range []string{"job-payload", "running", "attention", "later-revision", "guard-pending", "wrong-result-backup", "instance-not-ready", "instance-port", "unknown-status", "missing-guard", "trailing-json", "linked-job"} {
		t.Run(kind, func(t *testing.T) {
			fs, j := maintenanceAuthorityFixture(t, "completed")
			var job mysqlJob
			_ = mysqlMaintenancePrivateJSON(fs.Jobs, j.Operation.JobID+".json", 2<<20, &job)
			jobPath := filepath.Join(fs.Jobs, j.Operation.JobID+".json")
			guardPath := filepath.Join(fs.Overwrites, j.Operation.JobID+".json")
			instancePath := filepath.Join(fs.Config, j.Operation.Server.ID, "instance.json")
			switch kind {
			case "job-payload":
				job.Operation.Restore.CurrentTargetConditions = !job.Operation.Restore.CurrentTargetConditions
				_ = writeJSON(jobPath, job)
			case "running":
				job.Result.State = "running"
				_ = writeJSON(jobPath, job)
			case "attention":
				job.Result.DatabaseStatus = "needs_attention"
				_ = writeJSON(jobPath, job)
			case "later-revision":
				d := j.Operation.Database
				d.Revision++
				_ = writeJSON(filepath.Join(fs.Config, j.Operation.Server.ID, "databases", d.ID+".json"), d)
			case "guard-pending":
				j.Phase = "imported"
				_ = writeJSON(guardPath, j)
			case "wrong-result-backup":
				job.Result.Backup.SHA256 = core.Hash("foreign")
				_ = writeJSON(jobPath, job)
			case "instance-not-ready", "instance-port", "unknown-status":
				m := mysqlManifest{Server: j.Operation.Server, Ready: true}
				if kind == "instance-not-ready" {
					m.Ready = false
				} else if kind == "instance-port" {
					m.Server.Port++
				} else {
					m.Server.Status = "unknown"
				}
				_ = writeJSON(instancePath, m)
			case "missing-guard":
				_ = os.Remove(guardPath)
			case "trailing-json":
				f, _ := os.OpenFile(jobPath, os.O_APPEND|os.O_WRONLY, 0)
				_, _ = f.WriteString(" {} ")
				f.Close()
			case "linked-job":
				old := jobPath + ".old"
				_ = os.Rename(jobPath, old)
				_ = os.Symlink(old, jobPath)
			}
			if _, e := readMySQLMaintenanceAuthorityAt(fs, j.Operation); e == nil {
				t.Fatal("changed/unknown authority accepted")
			}
		})
	}
}

func TestMySQLMaintenanceManagedAuthorityNoGuardPreserved(t *testing.T) {
	fs, j := maintenanceAuthorityFixture(t, "rolled_back")
	_ = os.Remove(filepath.Join(fs.Overwrites, j.Operation.JobID+".json"))
	job := mysqlJob{Operation: j.Operation, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: "original no-data-guard closure"}}
	if e := writeJSON(filepath.Join(fs.Jobs, j.Operation.JobID+".json"), job); e != nil {
		t.Fatal(e)
	}
	a, e := readMySQLMaintenanceAuthorityAt(fs, j.Operation)
	if e != nil || a.Journal != nil || a.Decision.Outcome != "original_preserved" || a.Decision.Revision != j.Operation.PreviousDatabase.Revision {
		t.Fatal("exact original preservation refused", e)
	}
	files, e := holdMySQLMaintenanceArchives(context.Background(), fs.Backups, a)
	if e != nil || len(files) != 1 {
		t.Fatal("original selected archive missing", e)
	}
	for _, f := range files {
		f.Close()
	}
	job.Result.Backup = j.Backup
	_ = writeJSON(filepath.Join(fs.Jobs, j.Operation.JobID+".json"), job)
	if _, e = readMySQLMaintenanceAuthorityAt(fs, j.Operation); e == nil {
		t.Fatal("guard missing despite claimed before backup")
	}
}

func TestMySQLMaintenanceManagedLocksAndArchiveRetention(t *testing.T) {
	for _, kind := range []string{"runtime-mutation", "instance-job", "archive-deletion", "linked-instance-lock"} {
		t.Run(kind, func(t *testing.T) {
			fs, j := maintenanceAuthorityFixture(t, "completed")
			var hold *os.File
			var e error
			switch kind {
			case "runtime-mutation":
				hold, e = mysqlMaintenanceStateLockAt(fs.State, "runtime-lifecycle.lock", syscall.LOCK_EX)
			case "instance-job":
				hold, e = mysqlMaintenanceStateLockAt(fs.Jobs, j.Operation.Server.ID+".lock", syscall.LOCK_EX)
			case "archive-deletion":
				hold, e = lockMySQLBackupUseAt(fs.State, true)
			case "linked-instance-lock":
				name := filepath.Join(fs.Jobs, j.Operation.Server.ID+".lock")
				_ = os.Rename(name, name+".old")
				e = os.Symlink(name+".old", name)
			}
			if e != nil {
				t.Fatal(e)
			}
			if hold != nil {
				defer hold.Close()
			}
			if unlock, e := lockMySQLMaintenanceAuthorityAt(fs, j.Operation.Server.ID); e == nil {
				unlock()
				t.Fatal("busy/linked lock accepted")
			}
		})
	}
	fs, j := maintenanceAuthorityFixture(t, "completed")
	unlock, e := lockMySQLMaintenanceAuthorityAt(fs, j.Operation.Server.ID)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if f, e := lockMySQLBackupUseAt(fs.State, true); e == nil {
		f.Close()
		t.Fatal("archive deletion entered original cleanup")
	}
	a, e := readMySQLMaintenanceAuthorityAt(fs, j.Operation)
	if e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(fs.Backups, j.Operation.Server.ID, j.Operation.Backup.ID+".sql")
	if e = os.WriteFile(name, []byte("foreign archive"), 0600); e != nil {
		t.Fatal(e)
	}
	if files, e := holdMySQLMaintenanceArchives(context.Background(), fs.Backups, a); e == nil {
		for _, f := range files {
			f.Close()
		}
		t.Fatal("changed selected SQL accepted")
	}
}

func TestMySQLMaintenanceManagedDispatchRequiresCompleteStoppedProof(t *testing.T) {
	id := core.ID()
	unit := "panel-mysql-job@" + id + ".service"
	p := map[string]string{"LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0", "ControlPID": "0", "Job": "0", "Slice": "system.slice", "ControlGroup": ""}
	if e := mysqlMaintenanceDispatchStopped(id, p); e != nil {
		t.Fatal(e)
	}
	missing := map[string]string{"LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0", "ControlPID": "0", "Job": "0", "Slice": "", "ControlGroup": ""}
	if e := mysqlMaintenanceDispatchStopped(id, missing); e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{"LoadState", "ActiveState", "MainPID", "ControlPID", "Job", "Slice", "ControlGroup"} {
		t.Run(key, func(t *testing.T) {
			copy := map[string]string{}
			for k, v := range p {
				copy[k] = v
			}
			delete(copy, key)
			if e := mysqlMaintenanceDispatchStopped(id, copy); e == nil {
				t.Fatal("missing field assumed stopped")
			}
			copy[key] = "unknown"
			if e := mysqlMaintenanceDispatchStopped(id, copy); e == nil {
				t.Fatal("unknown field assumed stopped")
			}
		})
	}
	for _, k := range []string{"MainPID", "ControlPID", "Job", "Slice", "ControlGroup"} {
		v := map[string]string{}
		for key, value := range missing {
			v[key] = value
		}
		v[k] = "1"
		if e := mysqlMaintenanceDispatchStopped(id, v); e == nil {
			t.Fatal("contradictory not-found accepted", k)
		}
	}
	p["Slice"] = "system-panel\\x2dmysql\\x2djob.slice"
	p["ControlGroup"] = "/system.slice/" + p["Slice"] + "/" + unit
	if e := mysqlMaintenanceDispatchStopped(id, p); e != nil {
		t.Fatal("canonical template cgroup rejected", e)
	}
	if e := mysqlMaintenanceDispatchStopped("../"+id, p); e == nil {
		t.Fatal("path accepted as original ID")
	}
}

func TestMySQLMaintenanceManagedStatusDoesNotExposeSecret(t *testing.T) {
	m := maintenanceAdminFixture(t)
	r := m.prepare()
	before, e := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
	if e != nil {
		t.Fatal(e)
	}
	s, e := inspectMySQLMaintenanceCleanupAt(m.base, m.op.JobID)
	if e != nil || s.AdministratorState != "prepared" || s.Retired || s.Attempts != 0 {
		t.Fatal("wrong read-only status", e)
	}
	after, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
	if !reflect.DeepEqual(before, after) || strings.Contains(fmtStatus(s), r.Secret) || strings.Contains(fmtStatus(s), r.SecretSHA) {
		t.Fatal("status changed original or exposed secret")
	}
	if _, e = inspectMySQLMaintenanceCleanupAt(m.base, core.ID()); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("missing original replaced", e)
	}
}

func fmtStatus(v MySQLMaintenanceCleanupStatus) string { raw, _ := json.Marshal(v); return string(raw) }

func TestMySQLMaintenanceManagedBootstrapPinsOriginalDescriptor(t *testing.T) {
	for _, kind := range []string{"pinned-fd", "wrong-sha", "linked-config", "oversize", "public-config"} {
		t.Run(kind, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("owned Linux root fixture")
			}
			base := privateFixtureDir(t)
			_ = os.Chmod(base, 0750)
			original := []byte("[client]\nuser=root\npassword=fixture-only-secret\n")
			name := filepath.Join(base, "root.cnf")
			if e := os.WriteFile(name, original, 0600); e != nil {
				t.Fatal(e)
			}
			want := core.Hash(string(original))
			switch kind {
			case "wrong-sha":
				want = core.Hash("different original config")
			case "linked-config":
				_ = os.Rename(name, name+".old")
				_ = os.Symlink(name+".old", name)
			case "oversize":
				_ = os.WriteFile(name, []byte(strings.Repeat("x", 4097)), 0600)
			case "public-config":
				_ = os.Chmod(name, 0644)
			}
			f, e := openMySQLMaintenanceBootstrapConfigAt(base, want)
			if kind != "pinned-fd" {
				if e == nil {
					f.Close()
					t.Fatal("changed/insecure credential accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			if e = os.Rename(name, name+".original"); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(name, []byte("replacement"), 0600); e != nil {
				t.Fatal(e)
			}
			got, e := io.ReadAll(f)
			if e != nil || string(got) != string(original) {
				t.Fatal("held original credential redirected", e)
			}
		})
	}
}
