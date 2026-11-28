//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMySQLMaintenanceProjectionActualCompletePlan(t *testing.T) {
	if os.Getenv("PANEL_M435_PROJECTION") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 complete maintenance projection acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	const base = q + "/m435-projection-v1"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_new_default_enabled": false, "normal_Core_API": false, "sources": []map[string]any{}, "targets": []map[string]any{}, "full_P0_passed": false}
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
		t.Fatal("original successful normal preconditions", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		if !t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			if e := os.Mkdir(vb, 0700); e != nil {
				t.Fatal(e)
			}
			sr, tr, archives, envs, plans, guards := vb+"/source", vb+"/target", vb+"/archives", vb+"/environments", vb+"/plans", vb+"/guards"
			for _, d := range []string{sr, tr, archives, envs, plans, guards} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			s := seed.Server
			s.ID = core.ID()
			s.Name = "M435 isolated ownership source"
			label := strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_")
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m435_plain_" + label, Status: "ready", Revision: 1, CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			external := "z_m435_dep_" + label
			reader := core.DatabaseBackupDefiner{User: "m435_reader_" + sourceIn.AttemptID[:8], Host: "localhost"}
			role := core.DatabaseBackupDefiner{User: "m435_role_" + sourceIn.AttemptID[:8], Host: "%"}
			legitimate := core.DatabaseBackupDefiner{User: "p_m_legitimate_" + sourceIn.AttemptID[:8], Host: "localhost"}
			main, ext := "`"+db.Name+"`", "`"+external+"`"
			source := map[string]any{"request": sourceIn, "logical_server": s, "database": db, "external": external, "reader": reader, "role": role, "legitimate_prefix": legitimate, "passed": false}
			report["sources"] = append(report["sources"].([]map[string]any), source)
			save()
			var exported *environmentPlanExport
			func() {
				safeToStop := true
				defer func() {
					if safeToStop {
						builtinNativeStop(t, sr, sourceIn, source, save)
					} else {
						source["left_original_source_running_for_observation"] = true
						save()
					}
				}()
				rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
				if e != nil {
					t.Error(e)
					return
				}
				p, _ := planMySQLRehearsal(sourceIn)
				dir := filepath.Join(sr, sourceIn.AttemptID)
				source["record"] = rec
				source["budget"] = builtinNativeBudget(t, ctx, p)
				save()
				query := func(sql string) (string, error) {
					return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
				}
				command := func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
				}
				rootClient := mysqlBackupClient{query: query, command: command}
				sql := "CREATE DATABASE " + main + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + ext + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE " + main + ".base_rows(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + main + ".base_rows VALUES(1,'café'),(2,'中😀'),(3,'historical');CREATE TABLE " + ext + ".marker(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + ext + ".marker VALUES(1,'stable');CREATE USER " + mysqlAccountNoBackslash(reader) + " ACCOUNT LOCK;CREATE USER " + mysqlAccountNoBackslash(legitimate) + " ACCOUNT UNLOCK;CREATE ROLE " + mysqlAccountNoBackslash(role) + ";GRANT SELECT ON " + main + ".* TO " + mysqlAccountNoBackslash(role) + ";GRANT SELECT,EXECUTE ON " + ext + ".* TO " + mysqlAccountNoBackslash(role) + ";GRANT " + mysqlAccountNoBackslash(role) + " TO " + mysqlAccountNoBackslash(reader) + ";SET DEFAULT ROLE " + mysqlAccountNoBackslash(role) + " TO " + mysqlAccountNoBackslash(reader) + ";CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW " + ext + ".primary_view AS SELECT id,label FROM " + main + ".base_rows;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " FUNCTION " + ext + ".read_primary() RETURNS VARCHAR(40) READS SQL DATA SQL SECURITY DEFINER RETURN(SELECT label FROM " + main + ".base_rows WHERE id=1);CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " PROCEDURE " + ext + ".denied_write() SQL SECURITY DEFINER INSERT INTO " + main + ".base_rows VALUES(99,'forbidden');SET GLOBAL mandatory_roles=" + mysqlUTF8Literal(mysqlAccountNoBackslash(role)) + ";SET GLOBAL event_scheduler=ON;"
				if _, e = query(sql); e != nil {
					t.Error(e)
					return
				}
				backup, e := backupMySQLSnapshotWithClientAt(archives, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, rootClient)
				if e != nil {
					t.Error(e)
					return
				}
				op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s, Database: db, PreviousDatabase: &db, Backup: backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
				op.Database.Revision++
				op.Database.LastJobID = op.JobID
				req := mysqlRehearsalRequest{JobID: op.JobID, AttemptID: core.ID(), Server: s, Database: op.Database, Backup: backup}
				image, e := inspectMySQLRestoreImage(req, query, command)
				if e != nil {
					t.Error(e)
					return
				}
				before, e := observeMySQLRehearsalPrivilegesMode(req, query, true)
				if e != nil {
					t.Error(e)
					return
				}
				source["before_administrator_graph_SHA256"] = before.GraphSHA256
				source["before_administrator_nodes"] = len(before.Graph.Nodes)
				business := "SELECT id,label FROM " + main + ".base_rows WHERE id<>44 ORDER BY id;SELECT id,label FROM " + ext + ".primary_view WHERE id<>44 ORDER BY id;SELECT " + ext + ".read_primary();SELECT COUNT(*) FROM " + main + ".base_rows WHERE id=44;"
				businessResult, e := query(business)
				if e != nil {
					t.Error(e)
					return
				}
				if _, e = query("INSERT INTO " + main + ".base_rows VALUES(44,'current-only');"); e != nil {
					t.Error(e)
					return
				}
				currentImage, e := inspectMySQLRestoreImage(req, query, command)
				if e != nil {
					t.Error(e)
					return
				}
				currentImageJSON, _ := json.Marshal(currentImage)
				source["original_preserved_image"] = currentImage
				decision := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash(string(currentImageJSON))}
				ep, e := observeMySQLMaintenanceEndpoint(ctx, func(_ context.Context, sql string) (string, error) { return query(sql) })
				if e != nil {
					t.Error(e)
					return
				}
				release, _ := runtimecatalog.Find(s.ReleaseID)
				cliSHA, e := verifiedRuntimeFileSHA(release.CLI())
				if e != nil {
					t.Error(e)
					return
				}
				dumpSHA, e := verifiedRuntimeFileSHA(release.Prefix() + "/bin/mysqldump")
				if e != nil {
					t.Error(e)
					return
				}
				config, e := rehearsalPrivateBytes(dir, "root.cnf", 4096)
				if e != nil {
					t.Error(e)
					return
				}
				consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: s.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
				bootstrap := func(_ context.Context, sql string) (string, error) { return query(sql) }
				r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, guards, op, consent, mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}, core.Hash(string(config)), bootstrap)
				if e != nil {
					t.Error(e)
					return
				}
				source["operation"] = op
				source["administrator"] = r.Administrator
				source["guards"] = guards
				save()
				safeToStop = false
				own := func(c context.Context, sql string) (string, error) {
					return mysqlMaintenanceAdminQueryAt(c, guards, op.JobID, sql)
				}
				defer func() {
					current, read := readMySQLMaintenanceAdminAt(guards, op.JobID)
					if read != nil {
						source["retirement_error"] = read.Error()
						save()
						return
					}
					g, ge := readMySQLRestoreMaintenanceAt(guards, op.JobID)
					if ge == nil && g.Phase != "released" {
						if e := releaseMySQLRestoreMaintenanceAt(ctx, guards, op.JobID, decision, own); e != nil {
							source["retirement_error"] = e.Error()
							save()
							return
						}
					}
					if current.Phase != "retired" {
						if e := retireMySQLMaintenanceAdminSourceAt(ctx, guards, op.JobID, decision, bootstrap, own); e != nil {
							source["retirement_error"] = e.Error()
							save()
							return
						}
					}
					current, read = readMySQLMaintenanceAdminAt(guards, op.JobID)
					if read != nil || current.Phase != "retired" || current.Secret != "" {
						source["retirement_error"] = "original administrator not retired"
						save()
						return
					}
					if _, e := query("SELECT @@version,CURRENT_USER();"); e != nil {
						source["retirement_error"] = e.Error()
						save()
						return
					}
					afterImage, e := inspectMySQLRestoreImage(req, query, command)
					if e != nil || afterImage != currentImage {
						source["retirement_error"] = "source original data image not preserved"
						save()
						return
					}
					source["administrator_retired_secret_absent"] = true
					source["original_root_reopened"] = true
					safeToStop = true
					save()
				}()
				if e = ensureMySQLMaintenanceAdminSourceAt(ctx, guards, op.JobID, bootstrap, own); e != nil {
					t.Error(e)
					return
				}
				if _, e = prepareMySQLRestoreMaintenanceAt(ctx, guards, op, consent, own); e != nil {
					t.Error(e)
					return
				}
				client := mysqlBackupClient{query: func(sql string) (string, error) { return own(ctx, sql) }, command: func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlMaintenanceAdminCommandAt(ctx, guards, op.JobID, tool, args, in, out)
				}}
				projected, e := mysqlMaintenanceRestoreClientAt(ctx, guards, op, client)
				if e != nil {
					t.Error(e)
					return
				}
				if _, e = own(ctx, mysqlMaintenanceLocalACL+"ALTER USER 'root'@'localhost' ACCOUNT LOCK;\n"); e != nil {
					t.Error(e)
					return
				}
				if _, e = mysqlMaintenanceRestoreClientAt(ctx, guards, op, client); e == nil {
					t.Error("foreign prepared lock adopted")
					return
				}
				source["prepared_foreign_lock_refused"] = true
				if _, e = own(ctx, mysqlMaintenanceLocalACL+"ALTER USER 'root'@'localhost' ACCOUNT UNLOCK;\n"); e != nil {
					t.Error(e)
					return
				}
				if e = enterMySQLRestoreMaintenanceAt(ctx, guards, op.JobID, own); e != nil {
					t.Error(e)
					return
				}
				if e = projected.maintenance.fence(ctx); e == nil {
					t.Error("old prepared lease adopted later phase")
					return
				}
				source["old_phase_lease_refused"] = true
				projected, e = mysqlMaintenanceRestoreClientAt(ctx, guards, op, client)
				if e != nil {
					t.Error(e)
					return
				}
				plan, e := prepareRestoreRehearsalPlanSourceAt(ctx, plans, archives, envs, op, false, true, projected)
				if e != nil {
					source["error"] = e.Error()
					save()
					t.Error("complete maintenance plan", e)
					return
				}
				envelope, e := readMySQLRestorePrivilegeEnvelopeAt(plans, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				c := envelope.Context
				if c.Maintenance == nil || c.GraphSHA256 != before.GraphSHA256 || !reflect.DeepEqual(c.Graph, before.Graph) || len(c.Graph.Nodes) != len(before.Graph.Nodes) {
					t.Error("owned administrator or locked accounts changed original complete graph")
					return
				}
				for _, n := range c.Graph.Nodes {
					if n.Account == r.Administrator {
						t.Error("temporary ALL copied")
						return
					}
				}
				kept := map[string][]byte{}
				for _, name := range []string{op.JobID + ".json", op.JobID + ".privileges.json", op.JobID + ".capture-intent.json"} {
					kept[name], e = os.ReadFile(filepath.Join(plans, name))
					if e != nil {
						t.Error(e)
						return
					}
				}
				if e = verifyRestoreEnvironmentCurrentAt(ctx, plans, envs, plan, projected); e != nil {
					source["error"] = e.Error()
					save()
					t.Error(e)
					return
				}
				noSQL := mysqlBackupClient{query: func(string) (string, error) {
					t.Error("plain client queried instead of origin refusal")
					return "", nil
				}}
				if e = verifyRestoreEnvironmentCurrentAt(ctx, plans, envs, plan, noSQL); e == nil {
					t.Error("original ownership omitted on current verify")
					return
				}
				source["plain_client_refused_before_SQL"] = true
				if _, e = own(ctx, "GRANT INSERT ON "+ext+".* TO "+mysqlAccountNoBackslash(reader)+";"); e != nil {
					t.Error(e)
					return
				}
				e = verifyRestoreEnvironmentCurrentAt(ctx, plans, envs, plan, projected)
				if e == nil {
					t.Error("real authorization drift ignored")
					return
				}
				source["authorization_drift_error"] = e.Error()
				if _, e = own(ctx, "REVOKE INSERT ON "+ext+".* FROM "+mysqlAccountNoBackslash(reader)+";"); e != nil {
					t.Error(e)
					return
				}
				if e = verifyRestoreEnvironmentCurrentAt(ctx, plans, envs, plan, projected); e != nil {
					source["error"] = e.Error()
					save()
					t.Error(e)
					return
				}
				for name, want := range kept {
					raw, e := os.ReadFile(filepath.Join(plans, name))
					if e != nil || !reflect.DeepEqual(raw, want) {
						t.Error("verification refreshed original plan", e)
						return
					}
				}
				x := environmentPlanExport{Archive: builtinNativeExport{ArchiveRoot: archives, Request: plan.Request, Context: c, Image: image, Query: business, Result: businessResult, Denied: "CALL " + ext + ".denied_write();", SourceRequest: sourceIn, SourceRecord: rec, SourceBudget: source["budget"].(string)}, Plan: plan, Plans: plans, Environments: envs, External: external}
				if e = writeJSON(vb+"/export.json", x); e != nil {
					t.Error(e)
					return
				}
				exported = &x
				source["plan"] = plan
				source["context"] = c
				source["complete_original_graph_equal"] = true
				source["mandatory_roles_preserved"] = true
				source["legitimate_prefix_preserved"] = true
				source["passed"] = true
				save()
			}()
			if exported == nil || source["cleanup_phase"] != "completed" || source["administrator_retired_secret_absent"] != true {
				t.Fatal("original source incomplete; no target started")
			}
			x := *exported
			in := x.Archive.Request
			target := map[string]any{"request": in, "passed": false}
			report["targets"] = append(report["targets"].([]map[string]any), target)
			save()
			defer builtinNativeStop(t, tr, in, target, save)
			rec, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, plans, tr, archives, envs, x.Plan)
			target["record"] = rec
			if e != nil {
				target["error"] = e.Error()
				save()
				t.Fatal(e)
			}
			if rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Archive.Image {
				t.Fatal("same original plan did not validate")
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(tr, in.AttemptID)
			target["budget"] = builtinNativeBudget(t, ctx, p)
			query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
			got, e := query(x.Archive.Query)
			if e != nil || got != x.Archive.Result {
				t.Fatal("dependency role business changed", e)
			}
			if _, e = query(x.Archive.Denied); e == nil || !strings.Contains(e.Error(), "MySQL 1142") {
				t.Fatal("denied write accepted", e)
			}
			if own := x.Archive.Context.Maintenance.Administrator; own.User == "" {
				t.Fatal("no original owner")
			} else {
				count, e := query("SELECT COUNT(*) FROM mysql.user WHERE " + mysqlDefinerWhere(own) + ";")
				if e != nil || count != "0" {
					t.Fatal("source temporary administrator imported", e)
				}
			}
			kept, _ := os.ReadFile(dir + "/record.json")
			app, _ := os.ReadFile(dir + "/privilege-application.json")
			again, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, plans, tr, archives, envs, x.Plan)
			after, _ := os.ReadFile(dir + "/record.json")
			afterApp, _ := os.ReadFile(dir + "/privilege-application.json")
			if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID || !reflect.DeepEqual(kept, after) || !reflect.DeepEqual(app, afterApp) {
				t.Fatal("original validated context replayed", e)
			}
			target["actual_business"] = got
			target["write_1142"] = true
			target["source_temporary_account_absent"] = true
			target["same_original_record_no_reimport"] = true
			target["passed"] = true
			save()
		}) {
			break
		}
	}
	report["passed"] = !t.Failed()
	save()
}
