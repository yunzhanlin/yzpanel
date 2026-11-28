//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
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

type maintenanceAdminNativeClaim struct {
	Registry   string                `json:"registry"`
	Request    mysqlRehearsalRequest `json:"request"`
	PID        int                   `json:"PID"`
	Invocation string                `json:"invocation"`
	Job        string                `json:"job"`
	Binding    string                `json:"binding"`
	ConfigSHA  string                `json:"original_config_SHA256"`
	ProgramSHA string                `json:"test_program_SHA256"`
}

func maintenanceAdminNativeBootstrap(ctx context.Context, registry string, req mysqlRehearsalRequest, configSHA string) mysqlRestoreQuery {
	p, _ := planMySQLRehearsal(req)
	dir := filepath.Join(registry, req.AttemptID)
	return func(c context.Context, sql string) (string, error) {
		raw, e := rehearsalPrivateBytes(dir, "root.cnf", 4096)
		if e != nil || core.Hash(string(raw)) != configSHA {
			return "", errors.New("original owned bootstrap credential changed")
		}
		release, _ := runtimecatalog.Find(req.Server.ReleaseID)
		cmd := exec.CommandContext(c, filepath.Join(filepath.Dir(p.Binary), "mysql"), "--defaults-file="+filepath.Join(dir, "root.cnf"), "--batch", "--raw", "--skip-column-names", "--binary-mode", "--default-character-set=utf8mb4", "--local-infile=0", "--skip-reconnect", "--connect-timeout=10")
		cmd.Env, cmd.Stdin, cmd.WaitDelay = mysqlEnv(release), strings.NewReader(sql), 2*time.Second
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		out, stderr := &boundedBuffer{max: maxMySQLRestoreMaintenance}, &boundedBuffer{max: 2048}
		cmd.Stdout, cmd.Stderr = out, stderr
		if e := cmd.Run(); e != nil {
			for _, line := range strings.Split(stderr.String(), "\n") {
				f := strings.Fields(line)
				if len(f) > 1 && f[0] == "ERROR" {
					return "", errors.New("owned bootstrap MySQL " + f[1])
				}
			}
			return "", errors.New("owned bootstrap command failed")
		}
		if out.truncated {
			return "", errors.New("owned bootstrap output exceeded bound")
		}
		return strings.TrimSpace(out.String()), nil
	}
}

func TestMySQLMaintenanceAdminPrivateWorkerChild(t *testing.T) {
	base := os.Getenv("PANEL_M431_ADMIN_CHILD")
	if base == "" || os.Geteuid() != 0 {
		t.Skip("explicit owned maintenance administrator child")
	}
	if !strings.HasPrefix(base, "/var/lib/panel-m410-qa/m431-admin-v1/") {
		t.Fatal("foreign claim")
	}
	var c maintenanceAdminNativeClaim
	raw, e := rehearsalPrivateBytes(base, "claim.json", 64<<10)
	if e != nil || decodeNginxGuardObject(raw, &c) != nil {
		t.Fatal("original child claim", e)
	}
	program, e := maintenanceTestProgramSHA()
	if e != nil || program != c.ProgramSHA {
		t.Fatal("original test program changed", e)
	}
	r, e := readMySQLMaintenanceAdminAt(base, c.Job)
	if e != nil || r.Binding != c.Binding || r.BootstrapConfigSHA != c.ConfigSHA {
		t.Fatal("original private administrator intent", e)
	}
	p, _ := planMySQLRehearsal(c.Request)
	rec, e := readMySQLRehearsal(filepath.Join(c.Registry, c.Request.AttemptID), c.Request)
	if e == nil {
		rec, e = observeMySQLRehearsal(context.Background(), p, rec)
	}
	if e != nil || rec.PID != c.PID || rec.InvocationID != c.Invocation {
		t.Fatal("original source identity", e)
	}
	bootstrap := maintenanceAdminNativeBootstrap(context.Background(), c.Registry, c.Request, c.ConfigSHA)
	query := func(ctx context.Context, sql string) (string, error) {
		out, e := bootstrap(ctx, sql)
		if e == nil && strings.Contains(sql, ";CREATE USER ") {
			stored, e := readMySQLMaintenanceAdminAt(base, c.Job)
			if e != nil || stored.Phase != "creating" || stored.Binding != c.Binding || core.Hash(sql) != stored.CreationSQLSHA {
				t.Fatal("original durable creation phase", e)
			}
			if e = writeJSON(base+"/child-created.json", map[string]any{"PID": os.Getpid(), "job": c.Job, "binding": c.Binding, "creation_SQL_SHA256": core.Hash(sql), "phase": "creating", "at": core.Now()}); e != nil {
				return "", e
			}
			for {
				time.Sleep(time.Second)
			}
		}
		return out, e
	}
	if e = ensureMySQLMaintenanceAdminAt(context.Background(), base, c.Job, query); e != nil {
		t.Fatal(e)
	}
	t.Fatal("child was expected to be killed before ready publication")
}

func TestMySQLMaintenanceAdminActualBoundLifecycle(t *testing.T) {
	if os.Getenv("PANEL_M431_ADMIN_LIFECYCLE") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 administrator lifecycle acceptance")
	}
	runMySQLMaintenanceAdminNative(t, false)
}

func TestMySQLMaintenanceAdminActualMaintenanceWithXAScope(t *testing.T) {
	if os.Getenv("PANEL_M431_ADMIN_XA_MAINTENANCE") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit new maintenance scope only")
	}
	runMySQLMaintenanceAdminNative(t, true)
}

func runMySQLMaintenanceAdminNative(t *testing.T, normalOnly bool) {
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
		t.Fatal("original seed", e)
	}
	version := "v1"
	if normalOnly {
		version = "v4"
	}
	base := q + "/m431-admin-" + version
	if e = os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not replay successful producer", e)
	}
	report := map[string]any{"format": 1, "passed": false, "source_installed": false, "normal_Core_Root_job": false, "installed_Root_killed": false, "cases": []map[string]any{}, "new_maintenance_scope_only": normalOnly}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + seed.Server.ReleaseID
			registry := vb + "/source"
			for _, d := range []string{vb, registry} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			req := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			item := map[string]any{"request": req, "passed": false, "runs": []map[string]any{}}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			defer builtinNativeStop(t, registry, req, item, persist)
			rec, e := prepareMySQLRehearsalAt(ctx, registry, mysqlBackups, req)
			if e != nil {
				item["error"] = e.Error()
				persist()
				t.Fatal(e)
			}
			p, _ := planMySQLRehearsal(req)
			dir := filepath.Join(registry, req.AttemptID)
			item["record"], item["budget"] = rec, builtinNativeBudget(t, ctx, p)
			persist()
			config, e := rehearsalPrivateBytes(dir, "root.cnf", 4096)
			if e != nil {
				t.Fatal(e)
			}
			configSHA := core.Hash(string(config))
			bootstrap := maintenanceAdminNativeBootstrap(ctx, registry, req, configSHA)
			must := func(sql string) string {
				out, e := bootstrap(ctx, sql)
				if e != nil {
					t.Fatal(e)
				}
				return out
			}
			must("CREATE DATABASE m431_owned;CREATE TABLE m431_owned.rows_owned(id INT PRIMARY KEY);INSERT INTO m431_owned.rows_owned VALUES(7);CREATE USER 'm431_original'@'localhost' IDENTIFIED BY '" + core.ID() + core.ID() + "';GRANT SELECT ON m431_owned.* TO 'm431_original'@'localhost';SET GLOBAL event_scheduler=ON;\n")
			ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
			if e != nil || ep.Socket != p.Socket || ep.Actor != "root@localhost" || ep.Version != seed.Backup.Version {
				t.Fatal("attested original private endpoint", e)
			}
			runtime, _ := runtimecatalog.Find(seed.Server.ReleaseID)
			cliSHA, e := wafNativeFileSHA(ctx, runtime.CLI(), 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			dumpSHA, e := wafNativeFileSHA(ctx, runtime.Prefix()+"/bin/mysqldump", 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			target := mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}
			for _, partial := range []bool{false, true} {
				if normalOnly && partial {
					continue
				}
				label := "original-create-worker-kill-and-maintenance"
				if normalOnly {
					label = "new-maintenance-and-XA-scope"
				}
				if partial {
					label = "partial-create-observe-and-owned-cleanup"
				}
				t.Run(label, func(t *testing.T) {
					cb := vb + "/" + label
					if e := os.Mkdir(cb, 0700); e != nil {
						t.Fatal(e)
					}
					op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: seed.Server, Database: seed.Delivered, PreviousDatabase: &seed.Delivered, Backup: seed.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
					op.Database.Revision++
					op.Database.LastJobID = op.JobID
					consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: op.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
					r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, cb, op, consent, target, configSHA, bootstrap)
					if e != nil {
						t.Fatal(e)
					}
					entry := map[string]any{"operation": op, "consent": consent, "original_binding": r.Binding, "intent_binding": r.IntentBinding, "secret_SHA256": r.SecretSHA, "creation_SQL_SHA256": r.CreationSQLSHA, "target": target, "passed": false, "partial": partial}
					item["runs"] = append(item["runs"].([]map[string]any), entry)
					persist()
					decision := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("owned private rows id7")}
					defer func() {
						clean, done := context.WithTimeout(context.Background(), 90*time.Second)
						defer done()
						g, ge := readMySQLRestoreMaintenanceAt(cb, op.JobID)
						if ge == nil && g.Phase != "released" {
							query := func(c context.Context, sql string) (string, error) {
								return mysqlMaintenanceAdminQueryAt(c, cb, op.JobID, sql)
							}
							if e := releaseMySQLRestoreMaintenanceAt(clean, cb, op.JobID, decision, query); e != nil {
								entry["deferred_release_error"] = e.Error()
								persist()
								return
							}
						}
						if e := retireMySQLMaintenanceAdminAt(clean, cb, op.JobID, decision, maintenanceAdminNativeBootstrap(clean, registry, req, configSHA)); e != nil {
							entry["deferred_retirement_error"] = e.Error()
							persist()
						}
					}()
					if !partial {
						if !normalOnly {
							executable, _ := os.Executable()
							program, e := maintenanceTestProgramSHA()
							if e != nil {
								t.Fatal(e)
							}
							claim := maintenanceAdminNativeClaim{Registry: registry, Request: req, PID: rec.PID, Invocation: rec.InvocationID, Job: op.JobID, Binding: r.Binding, ConfigSHA: configSHA, ProgramSHA: program}
							if e = writeJSON(cb+"/claim.json", claim); e != nil {
								t.Fatal(e)
							}
							log, e := os.OpenFile(cb+"/child.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
							if e != nil {
								t.Fatal(e)
							}
							defer log.Close()
							child := exec.CommandContext(ctx, executable, "-test.v", "-test.run=^TestMySQLMaintenanceAdminPrivateWorkerChild$", "-test.timeout=3m")
							child.Env = append(os.Environ(), "PANEL_M431_ADMIN_CHILD="+cb)
							child.Stdout, child.Stderr = log, log
							if e = child.Start(); e != nil {
								t.Fatal(e)
							}
							finished := make(chan error, 1)
							go func() { finished <- child.Wait() }()
							waited := false
							defer func() {
								if !waited {
									_ = child.Process.Kill()
									<-finished
								}
							}()
							deadline := time.Now().Add(60 * time.Second)
							for {
								if _, e := os.Stat(cb + "/child-created.json"); e == nil {
									break
								}
								if time.Now().After(deadline) {
									t.Fatal("original child creation marker not reached; observe original child/log")
								}
								select {
								case e := <-finished:
									waited = true
									t.Fatal("original creation child exited before marker", e)
								default:
								}
								time.Sleep(100 * time.Millisecond)
							}
							if e = child.Process.Kill(); e != nil {
								t.Fatal(e)
							}
							e = <-finished
							waited = true
							st, ok := child.ProcessState.Sys().(syscall.WaitStatus)
							if e == nil || !ok || !st.Signaled() || st.Signal() != syscall.SIGKILL {
								t.Fatal("original creation worker was not actually killed", e)
							}
							entry["actual_worker_SIGKILL"], entry["killed_worker_PID"] = true, child.Process.Pid
							stored, e := readMySQLMaintenanceAdminAt(cb, op.JobID)
							if e != nil || stored.Phase != "creating" || stored.Binding != r.Binding || stored.SecretSHA != r.SecretSHA {
								t.Fatal("original durable unknown creation intent lost", e)
							}
							replayed := 0
							query := func(c context.Context, sql string) (string, error) {
								if strings.Contains(sql, ";CREATE USER ") {
									replayed++
								}
								return bootstrap(c, sql)
							}
							if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, query); e != nil || replayed != 0 {
								entry["ensure_error"] = maintenanceAdminNativeError(e)
								persist()
								t.Fatal("original committed creation not observed without replay", e)
							}
						} else {
							created := 0
							normalBootstrap := func(c context.Context, sql string) (string, error) {
								if strings.Contains(sql, ";CREATE USER ") {
									created++
								}
								return bootstrap(c, sql)
							}
							if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, normalBootstrap); e != nil || created != 1 {
								t.Fatal("new original creation", e)
							}
							entry["new_creation_SQL_count"] = created
						}
						ready, e := readMySQLMaintenanceAdminAt(cb, op.JobID)
						if e != nil || ready.Phase != "ready" || ready.Binding != r.Binding || ready.SecretSHA != r.SecretSHA {
							t.Fatal("ready identity changed", e)
						}
						entry["ready_authentication_SHA256"], entry["original_create_not_replayed"] = ready.ReadyAuthSHA, true
						before, _ := os.ReadFile(filepath.Join(cb, op.JobID+".administrator.json"))
						if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, func(context.Context, string) (string, error) { t.Fatal("ready bootstrap replay"); return "", nil }); e != nil {
							t.Fatal(e)
						}
						after, _ := os.ReadFile(filepath.Join(cb, op.JobID+".administrator.json"))
						if string(before) != string(after) {
							t.Fatal("ready observer rewrote original")
						}
						client, e := mysqlMaintenanceAdminClientAt(ctx, cb, op.JobID)
						if e != nil {
							t.Fatal(e)
						}
						if normalOnly {
							if initial, e := mysqlMaintenanceAdminQueryAt(ctx, cb, op.JobID, "XA RECOVER;\n"); e != nil || initial != "" {
								t.Fatal("initial complete XA permission", e)
							}
							account := mysqlAccountNoBackslash(r.Administrator)
							if _, e = bootstrap(ctx, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';REVOKE XA_RECOVER_ADMIN ON *.* FROM "+account+";\n"); e != nil {
								t.Fatal(e)
							}
							_, missing := mysqlMaintenanceAdminQueryAt(ctx, cb, op.JobID, "XA RECOVER;\n")
							if missing == nil {
								t.Fatal("actual removed XA scope did not refuse", missing)
							}
							entry["actual_missing_XA_RECOVER_ADMIN_error"] = missing.Error()
							if _, e = bootstrap(ctx, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';GRANT XA_RECOVER_ADMIN ON *.* TO "+account+" WITH GRANT OPTION;\n"); e != nil {
								t.Fatal(e)
							}
							if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, bootstrap); e != nil {
								t.Fatal(e)
							}
							if pending, e := mysqlMaintenanceAdminQueryAt(ctx, cb, op.JobID, "XA RECOVER;\n"); e != nil || pending != "" {
								t.Fatal("actual restored XA scope", e)
							}
							entry["actual_XA_scope_restored"] = true
						}
						g, e := prepareMySQLRestoreMaintenanceWithAdminAt(ctx, cb, op.JobID)
						if e != nil {
							t.Fatal(e)
						}
						entry["maintenance_binding"] = g.Binding
						queryOwned := func(_ context.Context, sql string) (string, error) { return client.query(sql) }
						if e = enterMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, queryOwned); e != nil {
							entry["enter_error"] = maintenanceAdminNativeError(e)
							persist()
							t.Fatal(e)
						}
						if _, e = bootstrap(ctx, "SELECT 1;\n"); e == nil || !strings.Contains(e.Error(), "3118") {
							t.Fatal("original root was not locked", e)
						}
						if rows, e := client.query("SELECT COUNT(*),SUM(id) FROM m431_owned.rows_owned;\n"); e != nil || rows != "1\t7" {
							t.Fatal("bound sealed client failed while original root locked", e)
						}
						out := &boundedBuffer{max: 1 << 20}
						if e = client.command("mysqldump", []string{"--compact", "--no-create-info", "--skip-triggers", "--skip-extended-insert", "--skip-add-locks", "--hex-blob", "--skip-comments", "--set-gtid-purged=OFF", "--column-statistics=0", "--no-tablespaces", "--skip-lock-tables", "--", "m431_owned"}, nil, out); e != nil || out.truncated || !strings.Contains(out.String(), "(7)") {
							t.Fatal("bound dump failed while root locked", e)
						}
						entry["bound_dump_SHA256"] = core.Hash(out.String())
						entry["sealed_client_during_original_root_lock"] = true
						if e = releaseMySQLRestoreMaintenanceAt(ctx, cb, op.JobID, decision, queryOwned); e != nil {
							t.Fatal(e)
						}
					} else {
						attempts := 0
						partialBootstrap := func(c context.Context, sql string) (string, error) {
							if strings.Contains(sql, ";CREATE USER ") {
								attempts++
								end := strings.Index(sql, ";GRANT ")
								if end < 0 || !strings.Contains(sql[:end], ";CREATE USER ") {
									t.Fatal("creation statement shape")
								}
								_, e := bootstrap(c, sql[:end]+";\n")
								if e != nil {
									return "", e
								}
								return "", errors.New("explicit test interruption after actual CREATE before GRANT")
							}
							return bootstrap(c, sql)
						}
						if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, partialBootstrap); e == nil {
							t.Fatal("actual partial creation became ready")
						}
						stored, e := readMySQLMaintenanceAdminAt(cb, op.JobID)
						if e != nil || stored.Phase != "creating" {
							t.Fatal("partial original creating record", e)
						}
						if e = ensureMySQLMaintenanceAdminAt(ctx, cb, op.JobID, partialBootstrap); e == nil || attempts != 1 {
							t.Fatal("partial creation/GRANT replayed")
						}
						entry["partial_creation_error"], entry["actual_create_count"], entry["partial_grants_not_completed"] = maintenanceAdminNativeError(e), attempts, true
					}
					lost := 0
					lostDrop := func(c context.Context, sql string) (string, error) {
						out, e := bootstrap(c, sql)
						if e == nil && strings.Contains(sql, ";DROP USER ") {
							lost++
							return "", errors.New("explicit test lost CLI result after committed DROP")
						}
						return out, e
					}
					if e = retireMySQLMaintenanceAdminAt(ctx, cb, op.JobID, decision, lostDrop); e != nil || lost != 1 {
						entry["retire_error"] = maintenanceAdminNativeError(e)
						persist()
						t.Fatal("original committed DROP not observed", e)
					}
					retired, e := readMySQLMaintenanceAdminAt(cb, op.JobID)
					if e != nil || retired.Phase != "retired" || retired.Secret != "" || retired.Binding != r.Binding || retired.SecretSHA != r.SecretSHA {
						t.Fatal("retirement did not preserve identity/redact secret", e)
					}
					b, e := os.ReadFile(filepath.Join(cb, op.JobID+".administrator.json"))
					if e != nil || strings.Contains(string(b), `"secret":`) {
						t.Fatal("usable secret left in final record", e)
					}
					entry["retired_record_SHA256"], entry["lost_DROP_result_observed"], entry["original_root_config_SHA256"] = core.Hash(string(b)), true, configSHA
					refs, e := mysqlMaintenanceAdminReferencesAt(ctx, cb, seed.Server.ReleaseID)
					if e != nil || len(refs) != 0 {
						t.Fatal("retired administrator owns reference", e)
					}
					refs, e = mysqlMaintenanceReferencesAt(ctx, cb, seed.Server.ReleaseID)
					if e != nil || len(refs) != 0 {
						t.Fatal("original closed guard still owns reference", e)
					}
					if e = checkMySQLBackupAdminUseAt(ctx, cb, op.Backup); e != nil {
						t.Fatal(e)
					}
					if e = checkMySQLBackupMaintenanceUseAt(ctx, cb, op.Backup); e != nil {
						t.Fatal(e)
					}
					if _, e = mysqlMaintenanceAdminClientAt(ctx, cb, op.JobID); e == nil {
						t.Fatal("retired client was reusable")
					}
					if _, e = mysqlMaintenanceAdminQueryAt(ctx, cb, op.JobID, "SELECT 1;\n"); e == nil {
						t.Fatal("redacted secret still launched client")
					}
					if e = retireMySQLMaintenanceAdminAt(ctx, cb, op.JobID, decision, func(context.Context, string) (string, error) { t.Fatal("retired original DROP replay"); return "", nil }); e != nil {
						t.Fatal(e)
					}
					after, _ := os.ReadFile(filepath.Join(cb, op.JobID+".administrator.json"))
					if string(after) != string(b) {
						t.Fatal("final retirement receipt rewritten")
					}
					if must("SELECT COUNT(*),SUM(id),@@event_scheduler,@@offline_mode FROM m431_owned.rows_owned;\n") != "1\t7\tON\t0" {
						t.Fatal("original source data/state not restored")
					}
					entry["passed"], entry["retired_readonly_no_replay"], entry["pending_references_closed"] = true, true, true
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

func maintenanceAdminNativeError(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
