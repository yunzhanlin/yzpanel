//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type environmentPlanExport struct {
	Archive      builtinNativeExport       `json:"archive"`
	Plan         mysqlRestoreRehearsalPlan `json:"plan"`
	Intent       mysqlRestorePreparation   `json:"intent"`
	Environments string                    `json:"environments"`
	Plans        string                    `json:"plans"`
	External     string                    `json:"external"`
}

func TestMySQLFullEnvironmentPlanActualNoPrimaryDefiners(t *testing.T) {
	if os.Getenv("PANEL_M429_FULL_PLAN") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 full-plan acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(q + "/m421-controller.json")
	if err != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original seed identity", err)
	}
	base := q + "/m429-full-plan-v1"
	if err = os.Mkdir(base, 0700); err != nil {
		t.Fatal("do not repeat original producer", err)
	}
	report := map[string]any{"format": 1, "passed": false, "source_installed": false, "normal_default_Format2": true, "normal_Core_jobs": false, "sources": []map[string]any{}, "targets": []map[string]any{}}
	persist := func() {
		if err := writeJSON(base+"/result.json", report); err != nil {
			t.Error(err)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			if err = os.Mkdir(vb, 0700); err != nil {
				t.Fatal(err)
			}
			sr, tr, archives, environments, plans := vb+"/source", vb+"/target", vb+"/archives", vb+"/environments", vb+"/plans"
			for _, d := range []string{sr, tr, archives, environments, plans} {
				if err = os.Mkdir(d, 0700); err != nil {
					t.Fatal(err)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			s := seed.Server
			s.ID = core.ID()
			s.Name = "M429 private plan source"
			label := strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_")
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m429_plain_" + label, Status: "ready", Revision: 1, CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			external := "z_m429_dep_" + label
			reader, role := core.DatabaseBackupDefiner{User: "m429_reader_" + sourceIn.AttemptID[:8], Host: "localhost"}, core.DatabaseBackupDefiner{User: "m429_role_" + sourceIn.AttemptID[:8], Host: "%"}
			main, ext := "`"+db.Name+"`", "`"+external+"`"
			source := map[string]any{"request": sourceIn, "logical_server": s, "database": db, "external": external, "reader": reader, "role": role, "passed": false}
			report["sources"] = append(report["sources"].([]map[string]any), source)
			persist()
			if err = writeJSON(vb+"/claim.json", source); err != nil {
				t.Fatal(err)
			}
			var exported *environmentPlanExport
			func() {
				defer builtinNativeStop(t, sr, sourceIn, source, persist)
				rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				p, _ := planMySQLRehearsal(sourceIn)
				dir := filepath.Join(sr, sourceIn.AttemptID)
				source["record"] = rec
				source["budget"] = builtinNativeBudget(t, ctx, p)
				persist()
				query := func(sql string) (string, error) {
					return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
				}
				command := func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
				}
				client := mysqlBackupClient{query: query, command: command}
				sql := "CREATE DATABASE " + main + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + ext + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE " + main + ".base_rows(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + main + ".base_rows VALUES(1,'café'),(2,'中😀'),(3,'historical');CREATE TABLE " + ext + ".marker(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + ext + ".marker VALUES(1,'stable');CREATE USER " + mysqlAccountNoBackslash(reader) + " ACCOUNT LOCK;CREATE ROLE " + mysqlAccountNoBackslash(role) + ";GRANT SELECT ON " + main + ".* TO " + mysqlAccountNoBackslash(role) + ";GRANT SELECT,EXECUTE ON " + ext + ".* TO " + mysqlAccountNoBackslash(role) + ";GRANT " + mysqlAccountNoBackslash(role) + " TO " + mysqlAccountNoBackslash(reader) + ";SET DEFAULT ROLE " + mysqlAccountNoBackslash(role) + " TO " + mysqlAccountNoBackslash(reader) + ";CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW " + ext + ".primary_view AS SELECT id,label FROM " + main + ".base_rows;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " FUNCTION " + ext + ".read_primary() RETURNS VARCHAR(40) READS SQL DATA SQL SECURITY DEFINER RETURN(SELECT label FROM " + main + ".base_rows WHERE id=1);CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " PROCEDURE " + ext + ".denied_write() SQL SECURITY DEFINER INSERT INTO " + main + ".base_rows VALUES(99,'forbidden');"
				if _, e = query(sql); e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				backup, e := backupMySQLSnapshotWithClientAt(archives, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, client)
				if e != nil {
					t.Error(e)
					return
				}
				objects, e := core.ParseDatabaseBackupStoredObjects(backup.Provenance.StoredObjectsJSON)
				if e != nil || objects.Views+objects.Routines+objects.Triggers+objects.Events != 0 || len(objects.Definers) != 0 {
					t.Error("main backup unexpectedly has definers", e)
					return
				}
				op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s, Database: db, PreviousDatabase: &db, Backup: backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
				op.Database.Revision++
				op.Database.LastJobID = op.JobID
				plain := mysqlRehearsalRequest{JobID: op.JobID, AttemptID: core.ID(), Server: s, Database: op.Database, Backup: backup}
				image, e := inspectMySQLRestoreImage(plain, query, command)
				if e != nil {
					t.Error(e)
					return
				}
				business := "SELECT id,label FROM " + main + ".base_rows WHERE id<>44 ORDER BY id;SELECT id,label FROM " + ext + ".primary_view WHERE id<>44 ORDER BY id;SELECT " + ext + ".read_primary();SELECT COUNT(*) FROM " + main + ".base_rows WHERE id=44;"
				result, e := query(business)
				if e != nil {
					t.Error(e)
					return
				}
				if _, e = query("INSERT INTO " + main + ".base_rows VALUES(44,'current-only');"); e != nil {
					t.Error(e)
					return
				}
				plan, e := prepareRestoreRehearsalPlanSourceAt(ctx, plans, archives, environments, op, false, true, client)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error("full immutable plan", e)
					return
				}
				envelope, e := readMySQLRestorePrivilegeEnvelopeAt(plans, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				c := envelope.Context
				if plan.Format != 3 || c.Environment == nil || c.Graph.Mode != mysqlAuthorizationDependencyInventory || len(c.Graph.Roots) != 0 || len(c.Graph.Nodes) != 6 {
					t.Error("empty primary roots did not bind all dependency subjects", c.Graph)
					return
				}
				intent, e := readMySQLRestorePreparationAt(plans, op.JobID)
				if e != nil || intent.Request.AttemptID != plan.Request.AttemptID {
					t.Error("attempt not original durable intent", e)
					return
				}
				kept := map[string][]byte{}
				for _, name := range []string{op.JobID + ".json", op.JobID + ".privileges.json", op.JobID + ".capture-intent.json"} {
					kept[name], e = os.ReadFile(filepath.Join(plans, name))
					if e != nil {
						t.Error(e)
						return
					}
				}
				if e = verifyRestoreEnvironmentCurrentAt(ctx, plans, environments, plan, client); e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				if _, e = query("UPDATE " + ext + ".marker SET label='changed' WHERE id=1;"); e != nil {
					t.Error(e)
					return
				}
				e = verifyRestoreEnvironmentCurrentAt(ctx, plans, environments, plan, client)
				if e == nil {
					t.Error("dependency data drift accepted")
					return
				}
				source["data_drift_error"] = e.Error()
				if _, e = query("UPDATE " + ext + ".marker SET label='stable' WHERE id=1;"); e != nil {
					t.Error(e)
					return
				}
				if _, e = query("GRANT INSERT ON " + ext + ".* TO " + mysqlAccountNoBackslash(reader) + ";"); e != nil {
					t.Error(e)
					return
				}
				e = verifyRestoreEnvironmentCurrentAt(ctx, plans, environments, plan, client)
				if e == nil {
					t.Error("dependency authorization drift accepted")
					return
				}
				source["authorization_drift_error"] = e.Error()
				if _, e = query("REVOKE ALL PRIVILEGES,GRANT OPTION FROM " + mysqlAccountNoBackslash(reader) + ";"); e != nil {
					t.Error(e)
					return
				}
				if e = verifyRestoreEnvironmentCurrentAt(ctx, plans, environments, plan, client); e != nil {
					source["error"] = e.Error()
					persist()
					t.Error("restored source conditions", e)
					return
				}
				noSQL := mysqlBackupClient{query: func(string) (string, error) { t.Error("original plan recaptured"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { t.Error("original plan re-exported"); return nil }}
				if e = os.Remove(filepath.Join(plans, op.JobID+".json")); e != nil {
					t.Error(e)
					return
				}
				again, e := prepareRestoreRehearsalPlanSourceAt(ctx, plans, archives, environments, op, false, true, noSQL)
				if e != nil || again.Binding != plan.Binding {
					t.Error("joint plan not recovered", e)
					return
				}
				for name, raw := range kept {
					after, e := os.ReadFile(filepath.Join(plans, name))
					if e != nil || !reflect.DeepEqual(raw, after) {
						t.Error("original plan/context/intent bytes changed", name, e)
						return
					}
				}

				x := environmentPlanExport{Archive: builtinNativeExport{ArchiveRoot: archives, Request: plan.Request, Context: c, Image: image, Query: business, Result: result, Denied: "CALL " + ext + ".denied_write();", SourceRequest: sourceIn, SourceRecord: rec, SourceBudget: source["budget"].(string)}, Plan: plan, Intent: intent, Plans: plans, Environments: environments, External: external}
				if e = writeJSON(vb+"/export.json", x); e != nil {
					t.Error(e)
					return
				}
				exported = &x
				source["plan"] = plan
				source["context"] = c
				source["intent"] = intent
				source["empty_primary_definers_complete_graph"] = true
				source["same_original_publication_recovered"] = true
				source["passed"] = true
				persist()
			}()
			if exported == nil || source["cleanup_phase"] != "completed" {
				t.Fatal("source plan/cleanup incomplete; no target started")
			}
			x := *exported
			in := x.Archive.Request
			target := map[string]any{"request": in, "passed": false}
			report["targets"] = append(report["targets"].([]map[string]any), target)
			persist()
			defer builtinNativeStop(t, tr, in, target, persist)
			rec, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, plans, tr, archives, environments, x.Plan)
			target["record"] = rec
			if e != nil {
				target["error"] = e.Error()
			}
			persist()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Archive.Image {
				t.Fatal("original full plan consumer", e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(tr, in.AttemptID)
			target["budget"] = builtinNativeBudget(t, ctx, p)
			query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
			got, e := query(x.Archive.Query)
			if e != nil || got != x.Archive.Result {
				t.Fatal("dependency role business differs", e, got, x.Archive.Result)
			}
			if _, e = query(x.Archive.Denied); e == nil || !strings.Contains(e.Error(), "MySQL 1142") {
				t.Fatal("inactive write accepted", e)
			}
			before, _ := os.ReadFile(dir + "/record.json")
			appBefore, _ := os.ReadFile(dir + "/privilege-application.json")
			again, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, plans, tr, archives, environments, x.Plan)
			after, _ := os.ReadFile(dir + "/record.json")
			appAfter, _ := os.ReadFile(dir + "/privilege-application.json")
			if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(appBefore, appAfter) {
				t.Fatal("original validated plan re-imported or rewritten", e)
			}
			target["application"], e = readMySQLRehearsalPrivilegeApplication(dir, in, x.Archive.Context, rec)
			if e != nil {
				t.Fatal(e)
			}
			target["actual_business"] = got
			target["empty_main_definers_dependency_roles_preserved"] = true
			target["write_1142"] = true
			target["same_original_record_PID_no_reimport"] = true
			target["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
