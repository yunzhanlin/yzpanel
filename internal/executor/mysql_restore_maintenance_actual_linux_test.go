//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type maintenanceNativeClaim struct {
	Operation   core.DatabaseOperation         `json:"operation"`
	Consent     mysqlRestoreMaintenanceConsent `json:"consent"`
	Registry    string                         `json:"registry"`
	Request     mysqlRehearsalRequest          `json:"request"`
	PID         int                            `json:"PID"`
	Invocation  string                         `json:"invocation"`
	Config      string                         `json:"client_config"`
	ConfigSHA   string                         `json:"client_config_SHA256"`
	BinarySHA   string                         `json:"test_binary_SHA256"`
	Interrupted string                         `json:"interrupted_after_SQL"`
}

func maintenanceTestProgramSHA() (string, error) {
	executable, e := os.Executable()
	if e != nil {
		return "", e
	}
	f, e := os.Open(executable)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func maintenanceNativeClient(ctx context.Context, release, config, sql string) (string, error) {
	r, ok := runtimecatalog.Find(release)
	if !ok || r.Family != "mysql" {
		return "", errors.New("invalid private runtime")
	}
	cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/mysql", "--defaults-file="+config, "--batch", "--raw", "--skip-column-names", "--binary-mode", "--local-infile=0", "--connect-timeout=2", "--default-character-set=utf8mb4")
	cmd.Env, cmd.Stdin, cmd.WaitDelay = mysqlEnv(r), strings.NewReader(sql), time.Second
	out, stderr := &boundedBuffer{max: maxMySQLRestoreMaintenance}, &boundedBuffer{max: 2048}
	cmd.Stdout, cmd.Stderr = out, stderr
	if e := cmd.Run(); e != nil {
		// SQL can contain account credentials; retain only the error number.
		for _, line := range strings.Split(stderr.String(), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && f[0] == "ERROR" {
				return "", fmt.Errorf("private maintenance client MySQL %s", f[1])
			}
		}
		return "", errors.New("private maintenance client failed")
	}
	if out.truncated {
		return "", errors.New("private maintenance output truncated")
	}
	return strings.TrimSpace(out.String()), nil
}

// This worker is test-only. Its actual process is killed after one actual
// ACCOUNT LOCK, before the next SQL/phase. It is not the installed Root service.
func TestMySQLInstanceMaintenanceWorkerChild(t *testing.T) {
	base := os.Getenv("PANEL_M430_MAINTENANCE_CHILD")
	if base == "" || os.Geteuid() != 0 {
		t.Skip("explicit private maintenance child only")
	}
	if !strings.HasPrefix(base, "/var/lib/panel-m410-qa/m430-maintenance-v1/") && !strings.HasPrefix(base, "/var/lib/panel-m410-qa/m430-maintenance-v2/") {
		t.Fatal("foreign claim")
	}
	var c maintenanceNativeClaim
	raw, e := rehearsalPrivateBytes(base, "claim.json", 64<<10)
	if e != nil || decodeNginxGuardObject(raw, &c) != nil {
		t.Fatal("original claim", e)
	}
	progress := func(stage string) {
		if e := writeJSON(base+"/child-progress.json", map[string]any{"PID": os.Getpid(), "stage": stage, "at": core.Now(), "job": c.Operation.JobID, "attempt": c.Consent.AttemptID}); e != nil {
			t.Fatal(e)
		}
	}
	progress("claim_read")
	digest, e := maintenanceTestProgramSHA()
	if e != nil || digest != c.BinarySHA {
		t.Fatal("test executable changed", e)
	}
	progress("program_streaming_SHA_verified")
	config, e := rehearsalPrivateBytes(base, "maintenance.cnf", 1024)
	if e != nil || c.Config != filepath.Join(base, "maintenance.cnf") || core.Hash(string(config)) != c.ConfigSHA {
		t.Fatal("original private credential reference", e)
	}
	rec, e := readMySQLRehearsal(filepath.Join(c.Registry, c.Request.AttemptID), c.Request)
	p, _ := planMySQLRehearsal(c.Request)
	if e == nil {
		rec, e = observeMySQLRehearsal(context.Background(), p, rec)
	}
	if e != nil || rec.PID != c.PID || rec.InvocationID != c.Invocation {
		t.Fatal("original instance identity", e)
	}
	progress("original_instance_verified")
	query := func(ctx context.Context, sql string) (string, error) {
		out, e := maintenanceNativeClient(ctx, c.Request.Server.ReleaseID, c.Config, sql)
		if e == nil && sql == c.Interrupted {
			if e = writeJSON(base+"/child-after-lock.json", map[string]any{"PID": os.Getpid(), "original_job": c.Operation.JobID, "original_attempt": c.Consent.AttemptID, "SQL_SHA256": core.Hash(sql)}); e != nil {
				return "", e
			}
			progress("original_first_lock_completed_waiting_for_parent_SIGKILL")
			for {
				time.Sleep(time.Second)
			}
		}
		return out, e
	}
	progress("entering_original_maintenance_guard")
	if e = enterMySQLRestoreMaintenanceAt(context.Background(), base, c.Operation.JobID, query); e != nil {
		t.Fatal(e)
	}
	t.Fatal("child unexpectedly completed without interruption")
}

func TestMySQLInstanceMaintenanceActualPrivateRecovery(t *testing.T) {
	if os.Getenv("PANEL_M430_MAINTENANCE") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 maintenance acceptance required")
	}
	runMySQLInstanceMaintenanceActual(t, "v1", false)
}

// Explicit new source/attempt for ONLY the unproved 8.4 child-interruption
// scenario. The successful 8.0 scenarios and 8.4 normal scenario are not replayed.
func TestMySQLInstanceMaintenanceActualPrivateRecoveryRetry84(t *testing.T) {
	if os.Getenv("PANEL_M430_MAINTENANCE_RETRY84") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit new 8.4 interruption attempt required")
	}
	runMySQLInstanceMaintenanceActual(t, "v2", true)
}

func runMySQLInstanceMaintenanceActual(t *testing.T, version string, onlyRetry84 bool) {
	t.Helper()
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original source binding", e)
	}
	base := q + "/m430-maintenance-" + version
	if e = os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not repeat original producer", e)
	}
	report := map[string]any{"format": 1, "passed": false, "normal_Root_Core_restore": false, "installed_Root_killed": false, "business_credentials_changed": false, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		if onlyRetry84 && seed.Server.ReleaseID != "mysql-8.4.11" {
			continue
		}
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + seed.Server.ReleaseID
			registry := vb + "/source"
			for _, d := range []string{vb, registry} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			item := map[string]any{"request": in, "passed": false, "runs": []map[string]any{}}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			defer builtinNativeStop(t, registry, in, item, persist)
			rec, e := prepareMySQLRehearsalAt(ctx, registry, mysqlBackups, in)
			if e != nil {
				item["error"] = e.Error()
				persist()
				t.Fatal(e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(registry, in.AttemptID)
			item["record"], item["budget"] = rec, builtinNativeBudget(t, ctx, p)
			persist()
			root := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
			must := func(sql string) string {
				out, e := root(sql)
				if e != nil {
					t.Fatal(e)
				}
				return out
			}
			app := core.DatabaseBackupDefiner{User: "m430_app", Host: "localhost"}
			locked := core.DatabaseBackupDefiner{User: "m430_locked", Host: "%"}
			special := core.DatabaseBackupDefiner{User: "a'\\中", Host: "localhost"}
			appPassword := core.ID() + core.ID()
			must("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';CREATE DATABASE m430_owned;CREATE TABLE m430_owned.rows_owned(id INT PRIMARY KEY);INSERT INTO m430_owned.rows_owned VALUES(1);CREATE USER " + mysqlAccountNoBackslash(app) + " IDENTIFIED BY '" + appPassword + "';GRANT SELECT ON m430_owned.* TO " + mysqlAccountNoBackslash(app) + ";CREATE USER " + mysqlAccountNoBackslash(locked) + " ACCOUNT LOCK;CREATE USER " + mysqlAccountNoBackslash(special) + " IDENTIFIED BY '" + core.ID() + core.ID() + "';SET GLOBAL event_scheduler=ON;SET GLOBAL offline_mode=ON;\n")
			if must("SELECT @@offline_mode,CURRENT_USER();\n") != "1\troot@localhost" {
				t.Fatal("offline mode admin exception did not reproduce")
			}
			must("SET GLOBAL offline_mode=OFF;\n")
			item["offline_alone_keeps_privileged_root"] = true
			for _, killed := range []bool{false, true} {
				if onlyRetry84 && !killed {
					continue
				}
				label := "normal"
				if killed {
					label = "actual-worker-kill-after-first-lock"
				}
				t.Run(label, func(t *testing.T) {
					cb := vb + "/" + label
					if e := os.Mkdir(cb, 0700); e != nil {
						t.Fatal(e)
					}
					op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: seed.Server, Database: seed.Delivered, PreviousDatabase: &seed.Delivered, Backup: seed.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
					op.Database.Revision++
					op.Database.LastJobID = op.JobID
					c := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: op.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
					admin, password := mysqlMaintenanceAdministrator(c.AttemptID), core.ID()+core.ID()
					config := cb + "/maintenance.cnf"
					cnf := "[client]\nprotocol=SOCKET\nuser=" + admin.User + "\npassword=" + password + "\nsocket=" + p.Socket + "\n"
					if e := atomicWrite(config, []byte(cnf), 0600); e != nil {
						t.Fatal(e)
					}
					must("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';CREATE USER " + mysqlAccountNoBackslash(admin) + " IDENTIFIED BY '" + password + "';GRANT ALL PRIVILEGES ON *.* TO " + mysqlAccountNoBackslash(admin) + " WITH GRANT OPTION;\n")
					query := func(c context.Context, sql string) (string, error) {
						return maintenanceNativeClient(c, in.Server.ReleaseID, config, sql)
					}
					g, e := prepareMySQLRestoreMaintenanceAt(ctx, cb, op, c, query)
					if e != nil {
						t.Fatal(e)
					}
					run := map[string]any{"operation": op, "consent": c, "original_guard": g, "passed": false}
					item["runs"] = append(item["runs"].([]map[string]any), run)
					persist()
					decision := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("private owned table id=1")}
					// Even a failing assertion must restore this owned private source;
					// native process cleanup remains independent of SQL recovery.
					defer func() {
						clean, done := context.WithTimeout(context.Background(), 45*time.Second)
						defer done()
						if e := releaseMySQLRestoreMaintenanceAt(clean, cb, op.JobID, decision, query); e != nil {
							run["release_error"] = e.Error()
							persist()
							return
						}
						if _, e := root("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';DROP USER " + mysqlAccountNoBackslash(admin) + ";\n"); e != nil {
							t.Error(e)
							return
						}
						actual, e := os.ReadFile(config)
						if e != nil || string(actual) != cnf {
							t.Error("owned credential changed")
							return
						}
						if e = os.Remove(config); e != nil {
							t.Error(e)
						}
						persist()
					}()
					permissions := func() string {
						out := ""
						for _, a := range g.Original.Accounts {
							v, e := query(ctx, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';SHOW GRANTS FOR "+mysqlAccountNoBackslash(a.Account)+";\n")
							if e != nil {
								t.Fatal(e)
							}
							out += a.Account.User + "\x00" + a.Account.Host + "\x00" + v + "\n"
						}
						return core.Hash(out)
					}
					grants := permissions()
					if killed {
						executable, _ := os.Executable()
						programSHA, e := maintenanceTestProgramSHA()
						if e != nil {
							t.Fatal(e)
						}
						first := ""
						for _, a := range g.Original.Accounts {
							if a.Account != admin && a.Locked == "N" {
								first = mysqlMaintenanceLocalACL + "ALTER USER " + mysqlAccountNoBackslash(a.Account) + " ACCOUNT LOCK;\n"
								break
							}
						}
						claim := maintenanceNativeClaim{Operation: op, Consent: c, Registry: registry, Request: in, PID: rec.PID, Invocation: rec.InvocationID, Config: config, ConfigSHA: core.Hash(cnf), BinarySHA: programSHA, Interrupted: first}
						if e = writeJSON(cb+"/claim.json", claim); e != nil {
							t.Fatal(e)
						}
						child := exec.CommandContext(ctx, executable, "-test.v", "-test.run=^TestMySQLInstanceMaintenanceWorkerChild$", "-test.timeout=3m")
						child.Env = append(os.Environ(), "PANEL_M430_MAINTENANCE_CHILD="+cb)
						log, e := os.OpenFile(cb+"/child.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
						if e != nil {
							t.Fatal(e)
						}
						defer log.Close()
						child.Stdout, child.Stderr = log, log
						if e = child.Start(); e != nil {
							t.Fatal(e)
						}
						finished := make(chan error, 1)
						go func() { finished <- child.Wait() }()
						defer func() { _ = child.Process.Kill() }()
						deadline := time.Now().Add(45 * time.Second)
						for {
							if _, e := os.Stat(cb + "/child-after-lock.json"); e == nil {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("original child marker not reached; inspect child log")
							}
							select {
							case e := <-finished:
								t.Fatal("original child exited before interruption marker; inspect original progress/log", e)
							default:
							}
							time.Sleep(100 * time.Millisecond)
						}
						if e = child.Process.Kill(); e != nil {
							t.Fatal(e)
						}
						e = <-finished
						status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
						if e == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
							t.Fatal("actual worker was not SIGKILLed", e)
						}
						run["killed_worker_PID"], run["actual_SIGKILL"] = child.Process.Pid, true
						read, e := readMySQLRestoreMaintenanceAt(cb, op.JobID)
						if e != nil || read.Phase != "locking" || read.Binding != g.Binding {
							t.Fatal("original partial guard missing", e)
						}
						readCount := 0
						if e = enterMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, func(context.Context, string) (string, error) { readCount++; return "", errors.New("must not replay") }); e == nil || readCount != 0 {
							t.Fatal("dead worker original batch replayed")
						}
						run["partial_guard_phase"], run["original_batch_not_replayed"] = read.Phase, true
					} else {
						r, _ := runtimecatalog.Find(in.Server.ReleaseID)
						writer := exec.CommandContext(ctx, r.Prefix()+"/bin/mysql", "--defaults-file="+dir+"/root.cnf", "--batch", "--skip-column-names")
						writer.Env = mysqlEnv(r)
						writer.Stdin = strings.NewReader("START TRANSACTION;INSERT INTO m430_owned.rows_owned VALUES(99);DO SLEEP(60);COMMIT;\n")
						writer.Stdout, writer.Stderr = &boundedBuffer{max: 1024}, &boundedBuffer{max: 1024}
						if e = writer.Start(); e != nil {
							t.Fatal(e)
						}
						defer func() { _ = writer.Process.Kill() }()
						deadline := time.Now().Add(12 * time.Second)
						for {
							if must("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO='DO SLEEP(60)';\n") == "1" {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("original root transaction never started")
							}
							time.Sleep(100 * time.Millisecond)
						}
						if e = enterMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, query); e != nil {
							run["enter_error"] = e.Error()
							persist()
							t.Fatal(e)
						}
						if e = writer.Wait(); e == nil {
							t.Fatal("old high-privilege transaction was not disconnected")
						}
						if _, e = root("SELECT 1;\n"); e == nil || !strings.Contains(e.Error(), "3118") {
							t.Fatal("original root could reconnect during maintenance", e)
						}
						if out, e := query(ctx, "SELECT COUNT(*),SUM(id) FROM m430_owned.rows_owned;\n"); e != nil || out != "1\t1" {
							t.Fatal("old uncommitted transaction not rolled back", e)
						}
						run["old_root_connection_disconnected"], run["original_root_reconnect_3118"], run["uncommitted_99_rolled_back"] = true, true, true
					}
					if e = releaseMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, decision, query); e != nil {
						run["release_error"] = e.Error()
						persist()
						t.Fatal(e)
					}
					after, e := mysqlMaintenanceObserve(ctx, query)
					if e != nil || !sameJournalValue(after, g.Original) || permissions() != grants || must("SELECT COUNT(*),SUM(id),@@offline_mode,@@event_scheduler FROM m430_owned.rows_owned;\n") != "1\t1\t0\tON" {
						t.Fatal("source metadata/grants/rows/global state not restored", e)
					}
					name := cb + "/" + op.JobID + ".maintenance.json"
					original, _ := os.ReadFile(name)
					mutations := 0
					observe := func(c context.Context, sql string) (string, error) {
						if !strings.HasPrefix(sql, "SELECT ") {
							mutations++
						}
						return query(c, sql)
					}
					if e = releaseMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, decision, observe); e != nil {
						t.Fatal(e)
					}
					final, _ := os.ReadFile(name)
					if string(original) != string(final) || mutations != 0 {
						t.Fatal("finished maintenance replayed or refreshed")
					}
					run["passed"], run["original_grants_SHA256"], run["guard_SHA256"], run["released_observation_unchanged"] = true, grants, core.Hash(string(final)), true
					persist()
				})
			}
			item["passed"] = !t.Failed()
			persist()
		})
	}
	report["passed"] = !t.Failed()
	persist()
}
