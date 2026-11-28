//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMySQLPreMaintenanceActualOwnedPartialAndLostDrop(t *testing.T) {
	rootQuiet := os.Getenv("PANEL_M441_PREMAINTENANCE_ROOT_QUIET") == "1"
	retryV2 := os.Getenv("PANEL_M441_PREMAINTENANCE_RETRY_V2") == "1"
	if os.Getenv("PANEL_M441_PREMAINTENANCE_NATIVE") != "1" && !rootQuiet && !retryV2 || os.Geteuid() != 0 {
		t.Skip("explicit new owned Debian12 pre-maintenance acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	base := q + "/m441-premaintenance-native-v1"
	if rootQuiet {
		base = q + "/m441-premaintenance-root-quiet-v2"
	}
	if retryV2 {
		base = q + "/m441-premaintenance-native-v2"
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "cases": []map[string]any{}, "source_installed": false, "normal_installed_API": false, "canonical_Root_process_executed": false, "whole_restore_SQL_executed": false, "independent_systemd_cleanup_worker_executed": false, "source_kind": "new_owned_network_isolated_private_instance", "full_P0_passed": false}
	save := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	save()
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := rehearsalPrivateBytes(q, "m434-normal.json", 128<<10)
	if e != nil || core.Hash(string(raw)) != "5016c69df8439b9cca03b483d60f91bb50abe5751874d0a1bbb4f15f56e09ffd" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original immutable version/archive preconditions", e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		if !t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + seed.Server.ReleaseID
			sr := vb + "/source"
			fs := mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: mysqlMaintenanceAuthorityFS{State: vb + "/state", Jobs: vb + "/jobs", Guards: vb + "/guards", Overwrites: vb + "/overwrites", Config: vb + "/config", Backups: mysqlBackups}, Plans: vb + "/plans", Environments: vb + "/environments"}, Registry: vb + "/candidate-registry"}
			a := fs.Data.Authority
			for _, d := range []string{vb, sr, a.State, a.Jobs, a.Guards, a.Overwrites, a.Config, fs.Data.Plans, fs.Data.Environments, fs.Registry, filepath.Join(a.Config, seed.Server.ID), filepath.Join(a.Config, seed.Server.ID, "databases")} {
				if e = os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			request := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			item := map[string]any{"request": request, "passed": false, "runs": []map[string]any{}}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			save()
			defer builtinNativeStop(t, sr, request, item, save)
			rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, request)
			if e != nil {
				t.Fatal(e)
			}
			plan, _ := planMySQLRehearsal(request)
			item["record"], item["budget"] = rec, builtinNativeBudget(t, ctx, plan)
			save()
			dir := filepath.Join(sr, request.AttemptID)
			config, e := rehearsalPrivateBytes(dir, "root.cnf", 4096)
			if e != nil {
				t.Fatal(e)
			}
			configSHA := core.Hash(string(config))
			bootstrap := maintenanceAdminNativeBootstrap(ctx, sr, request, configSHA)
			must := func(sql string) string {
				out, e := bootstrap(ctx, sql)
				if e != nil {
					t.Fatal(e)
				}
				return out
			}
			name := "`" + seed.Delivered.Name + "`"
			must("CREATE DATABASE " + name + ";CREATE TABLE " + name + ".m441_sentinel(id INT PRIMARY KEY,label VARCHAR(32));INSERT INTO " + name + ".m441_sentinel VALUES(7,'café');SET GLOBAL event_scheduler=ON;\n")
			ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
			if e != nil {
				t.Fatal(e)
			}
			release, _ := runtimecatalog.Find(seed.Server.ReleaseID)
			cliSHA, e := verifiedRuntimeFileSHA(release.CLI())
			if e != nil {
				t.Fatal(e)
			}
			dumpSHA, e := verifiedRuntimeFileSHA(release.Prefix() + "/bin/mysqldump")
			if e != nil {
				t.Fatal(e)
			}
			target := mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}
			kinds := []string{"prepared-absent", "creating-partial", "drop-not-submitted", "drop-committed-lost-reply"}
			if rootQuiet {
				kinds = []string{"creating-with-old-root-statement"}
			}
			if retryV2 {
				kinds = append(kinds, "creating-with-old-root-statement")
			}
			for _, kind := range kinds {
				if !t.Run(kind, func(t *testing.T) {
					op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: seed.Server, Database: seed.Delivered, PreviousDatabase: &seed.Delivered, Backup: seed.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 2, PauseInstanceEvents: true, DisconnectInstanceClients: true, LockInstanceAccounts: true}}
					op.Database.Revision++
					op.Database.LastJobID = op.JobID
					for n, v := range map[string]any{filepath.Join(a.Config, op.Server.ID, "instance.json"): mysqlManifest{Server: op.Server, Ready: true}, filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"): seed.Delivered, filepath.Join(a.Jobs, op.JobID+".json"): mysqlJob{Operation: op, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "owned preparation interrupted"}}} {
						if e = writeJSON(n, v); e != nil {
							t.Fatal(e)
						}
					}
					consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, ServerID: op.Server.ID, AttemptID: core.ID(), DisconnectClients: true, LockAccounts: true, PauseEvents: true}
					r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, a.Guards, op, consent, target, configSHA, bootstrap)
					if e != nil {
						t.Fatal(e)
					}
					entry := map[string]any{"kind": kind, "operation": op, "administrator_binding": r.Binding, "passed": false}
					item["runs"] = append(item["runs"].([]map[string]any), entry)
					save()
					if kind != "prepared-absent" {
						r.Phase = "creating"
						if e = saveMySQLMaintenanceAdminAt(a.Guards, r); e != nil {
							t.Fatal(e)
						}
						// Execute only CREATE USER from the exact original intent. No
						// static/dynamic grant is completed to make cleanup work.
						creation, e := mysqlMaintenanceAdminCreationSQL(r)
						if e != nil {
							t.Fatal(e)
						}
						cut := strings.Index(creation, ";GRANT ")
						if cut < 0 {
							t.Fatal("exact original CREATE boundary missing")
						}
						must(creation[:cut+1])
						entry["partial_creation_SQL_SHA256"] = core.Hash(creation[:cut+1])
					}
					before := must("SELECT id,label FROM " + name + ".m441_sentinel;")
					manifest := filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json")
					manifestBefore, _ := os.ReadFile(manifest)
					writes := 0
					lost := false
					initial := func(c context.Context, sql string) (string, error) {
						if strings.Contains(sql, "DROP USER ") {
							writes++
							if kind == "drop-not-submitted" {
								lost = true
								return "", errors.New("owned SQL adapter interrupted before DROP submission")
							}
							out, e := bootstrap(c, sql)
							if e == nil && kind == "drop-committed-lost-reply" {
								lost = true
								return "", errors.New("owned SQL adapter discarded committed DROP reply")
							}
							return out, e
						}
						return bootstrap(c, sql)
					}
					fence := func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, op.JobID) }
					own := func(c context.Context, sql string) (string, error) {
						return mysqlMaintenanceAdminQueryAt(c, a.Guards, op.JobID, sql)
					}
					if kind == "creating-with-old-root-statement" {
						done := make(chan error, 1)
						go func() { _, e := bootstrap(ctx, "SELECT SLEEP(8);"); done <- e }()
						observedBusy := false
						until := time.Now().Add(5 * time.Second)
						for time.Now().Before(until) {
							if _, e = mysqlMaintenanceAdminSessions(ctx, r, bootstrap, true); e != nil {
								observedBusy = true
								break
							}
							time.Sleep(50 * time.Millisecond)
						}
						if !observedBusy {
							t.Fatal("owned old root statement was not observed")
						}
						_, busyErr := closeMySQLWholePreMaintenanceAt(ctx, fs, op, fence, initial, own)
						if busyErr == nil || writes != 0 {
							t.Fatal("server-side root statement did not block retirement", busyErr)
						}
						current, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
						if e != nil || current.Phase != "creating" || current.Retirement != nil {
							t.Fatal("busy original administrator was changed", e)
						}
						proof, e := readMySQLPreMaintenanceAt(a, op)
						if e != nil {
							t.Fatal("original pre-retirement proof missing", e)
						}
						entry["old_root_statement_blocked"], entry["busy_error"], entry["original_pre_retirement_binding"] = true, busyErr.Error(), proof.Binding
						save()
						select {
						case e := <-done:
							if e != nil {
								t.Fatal("owned root statement did not finish naturally", e)
							}
						case <-time.After(12 * time.Second):
							t.Fatal("owned root statement remained; preserve original source")
						}
					}
					result, closeErr := closeMySQLWholePreMaintenanceAt(ctx, fs, op, fence, initial, own)
					entry["initial_result"], entry["DROP_submission_count"], entry["adapter_interruption"] = result, writes, lost
					if closeErr != nil {
						entry["initial_error"] = closeErr.Error()
					}
					save()
					if result.RestoreCleanup == nil || result.RestoreCleanup.Format != 2 || core.ValidateDatabaseRestoreCleanup(op, result) != nil {
						t.Fatal("missing typed pre-maintenance result", closeErr)
					}
					if kind == "drop-not-submitted" && closeErr == nil || kind != "drop-not-submitted" && kind != "drop-committed-lost-reply" && closeErr != nil || kind == "drop-committed-lost-reply" && !lost {
						t.Fatal("unexpected original cleanup outcome", closeErr)
					}
					entry["committed_drop_reply_loss_resolved_by_observation"] = kind == "drop-committed-lost-reply" && closeErr == nil
					proofPath := filepath.Join(a.Guards, op.JobID+".preparation-closed.json")
					proof, _ := os.ReadFile(proofPath)
					noSQL := func(context.Context, string) (string, error) {
						t.Fatal("same closure relaunched SQL client")
						return "", nil
					}
					if _, e = closeMySQLWholePreMaintenanceAt(ctx, fs, op, fence, noSQL, noSQL); e != nil {
						t.Fatal(e)
					}
					current, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
					if e != nil {
						t.Fatal(e)
					}
					if current.Phase == "dropping" {
						if e = checkMySQLWholeRestoreInstanceUseAt(ctx, a, op.Server.ID, core.ID()); e == nil {
							t.Fatal("unconfirmed cleanup released reservation")
						}
						authority, e := readMySQLMaintenanceAuthorityAt(a, op)
						if e != nil {
							t.Fatal("same independent worker authority", e)
						}
						attempt := core.ID()
						entry["explicit_cleanup_attempt"] = attempt
						if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, a.Guards, op.JobID, attempt, authority.Decision, bootstrap, fence); e != nil {
							t.Fatal(e)
						}
					}
					current, e = readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
					if e != nil || current.Phase != "retired" || current.Secret != "" {
						t.Fatal("owned identity not retired", e)
					}
					if present, e := mysqlMaintenanceAdminOriginalSource(ctx, current, bootstrap); e != nil || present {
						t.Fatal("original account/global state changed or temporary user remains", e)
					}
					if e = checkMySQLWholeRestoreInstanceUseAt(ctx, a, op.Server.ID, core.ID()); e != nil {
						t.Fatal("completed cleanup retained reservation", e)
					}
					afterProof, _ := os.ReadFile(proofPath)
					afterManifest, _ := os.ReadFile(manifest)
					if !reflect.DeepEqual(proof, afterProof) || !reflect.DeepEqual(manifestBefore, afterManifest) || must("SELECT id,label FROM "+name+".m441_sentinel;") != before {
						t.Fatal("original proof/data/manifest changed")
					}
					original, e := readMySQLRehearsal(dir, request)
					if e == nil {
						original, e = observeMySQLRehearsal(ctx, plan, original)
					}
					if e != nil || original.PID != rec.PID || original.InvocationID != rec.InvocationID {
						t.Fatal("original source process changed", e)
					}
					entry["retired_record"], entry["proof_SHA256"], entry["sentinel"], entry["original_PID"], entry["original_Invocation"], entry["passed"] = current, core.Hash(string(proof)), before, rec.PID, rec.InvocationID, true
					save()
				}) {
					return
				}
			}
			item["passed"] = true
			save()
		}) {
			return
		}
	}
	report["passed"] = true
	save()
}
