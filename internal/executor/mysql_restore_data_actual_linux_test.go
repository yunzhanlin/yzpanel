//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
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

func TestMySQLWholeRestoreDataActualCommitAndRollback(t *testing.T) {
	if os.Getenv("PANEL_M438_DATA") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 whole data-layer acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	const base = q + "/m438-data-native-v1"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_installed_API": false, "canonical_Root_process_executed": false, "candidate_rehearsal_executed": false, "expected_image_basis": "actual_source_at_selected_archive_capture_for_data_layer_QA_only", "cases": []map[string]any{}, "full_P0_passed": false}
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
		t.Fatal("original version preconditions", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		for _, outcome := range []string{"commit", "rollback"} {
			if !t.Run(seed.Server.ReleaseID+"-"+outcome, func(t *testing.T) {
				vb := base + "/" + strings.ReplaceAll(seed.Server.ReleaseID, ".", "-") + "-" + outcome
				if e := os.Mkdir(vb, 0700); e != nil {
					t.Fatal(e)
				}
				sr := vb + "/source"
				fs := mysqlWholeRestoreDataFS{Authority: mysqlMaintenanceAuthorityFS{State: vb + "/state", Jobs: vb + "/jobs", Guards: vb + "/guards", Overwrites: vb + "/overwrites", Config: vb + "/config", Backups: vb + "/archives"}, Plans: vb + "/plans", Environments: vb + "/environments"}
				a := fs.Authority
				for _, d := range []string{sr, a.State, a.Jobs, a.Guards, a.Overwrites, a.Config, a.Backups, fs.Plans, fs.Environments} {
					if e := os.Mkdir(d, 0700); e != nil {
						t.Fatal(e)
					}
				}
				sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
				c := map[string]any{"request": sourceIn, "outcome": outcome, "passed": false, "guards": a.Guards, "candidate_rehearsal_executed": false}
				report["cases"] = append(report["cases"].([]map[string]any), c)
				save()
				safeToStop := true
				defer func() {
					if safeToStop {
						builtinNativeStop(t, sr, sourceIn, c, save)
					} else {
						c["left_original_source_running_for_observation"] = true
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
				c["record"], c["budget"] = rec, builtinNativeBudget(t, ctx, p)
				save()
				query := func(sql string) (string, error) {
					return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
				}
				command := func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
				}
				s := seed.Server
				s.ID = core.ID()
				s.Name = "M438 private data source"
				db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m438_" + strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_") + "_" + outcome, Status: "ready", Revision: 1, CreatedAt: core.Now()}
				db.Username = "db_" + db.ID[:20]
				ext := "z_" + db.Name
				password := core.ID() + core.ID()
				account := core.DatabaseBackupDefiner{User: db.Username, Host: "localhost"}
				mainQ, extQ := "`"+db.Name+"`", "`"+ext+"`"
				sql := "CREATE DATABASE " + mainQ + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + extQ + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE " + mainQ + ".business(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + mainQ + ".business VALUES(1,'café'),(2,'historical');CREATE TABLE " + extQ + ".child(id INT PRIMARY KEY,parent INT,CONSTRAINT fk_parent FOREIGN KEY(parent) REFERENCES " + mainQ + ".business(id));INSERT INTO " + extQ + ".child VALUES(1,1),(2,NULL);CREATE DEFINER='root'@'localhost' VIEW " + extQ + ".parent_view AS SELECT id,label FROM " + mainQ + ".business;CREATE DEFINER='root'@'localhost' FUNCTION " + mainQ + ".read_count() RETURNS INT READS SQL DATA SQL SECURITY DEFINER RETURN (SELECT COUNT(*) FROM " + mainQ + ".business);CREATE USER " + mysqlAccountNoBackslash(account) + " IDENTIFIED BY '" + password + "';GRANT SELECT,INSERT ON " + mainQ + ".* TO " + mysqlAccountNoBackslash(account) + ";GRANT EXECUTE ON FUNCTION " + mainQ + ".read_count TO " + mysqlAccountNoBackslash(account) + " WITH GRANT OPTION;SET GLOBAL event_scheduler=ON;"
				if _, e = query(sql); e != nil {
					t.Error(e)
					return
				}
				backup, e := backupMySQLSnapshotWithClientAt(a.Backups, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, mysqlBackupClient{query: query, command: command})
				if e != nil {
					t.Error(e)
					return
				}
				op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s, Database: db, PreviousDatabase: &db, Backup: backup, Restore: &core.DatabaseRestoreConfirmation{Format: 2, PauseInstanceEvents: true, DisconnectInstanceClients: true, LockInstanceAccounts: true}}
				op.Database.Revision++
				op.Database.LastJobID = op.JobID
				if !validDatabaseRestoreOperation(op) {
					t.Error("QA operation violates unchanged product contract")
					return
				}
				c["operation"] = op
				selected, e := inspectMySQLRestoreImage(mysqlRehearsalRequest{JobID: op.JobID, AttemptID: core.ID(), Server: s, Database: op.Database, Backup: backup}, query, command)
				if e != nil {
					t.Error(e)
					return
				}
				c["selected_backup_time_image"] = selected
				if _, e = query("INSERT INTO " + mainQ + ".business VALUES(3,'current-only');"); e != nil {
					t.Error(e)
					return
				}
				for _, d := range []string{filepath.Join(a.Config, s.ID), filepath.Join(a.Config, s.ID, "databases")} {
					if e = os.Mkdir(d, 0700); e != nil {
						t.Error(e)
						return
					}
				}
				for name, value := range map[string]any{filepath.Join(a.Config, s.ID, "instance.json"): mysqlManifest{Server: s, Ready: true}, filepath.Join(a.Config, s.ID, "databases", db.ID+".json"): db, filepath.Join(a.Jobs, op.JobID+".json"): mysqlJob{Operation: op, Result: core.DatabaseResult{State: "running"}}} {
					if e = writeJSON(name, value); e != nil {
						t.Error(e)
						return
					}
				}
				for _, name := range []string{filepath.Join(a.State, "runtime-lifecycle.lock"), filepath.Join(a.Jobs, s.ID+".lock")} {
					if e = os.WriteFile(name, nil, 0600); e != nil {
						t.Error(e)
						return
					}
				}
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
				r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, a.Guards, op, consent, mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}, core.Hash(string(config)), bootstrap)
				if e != nil {
					t.Error(e)
					return
				}
				safeToStop = false
				c["administrator"] = r.Administrator
				save()
				own := func(c context.Context, sql string) (string, error) {
					return mysqlMaintenanceAdminQueryAt(c, a.Guards, op.JobID, sql)
				}
				if e = ensureMySQLMaintenanceAdminSourceAt(ctx, a.Guards, op.JobID, bootstrap, own); e != nil {
					t.Error(e)
					return
				}
				if _, e = prepareMySQLRestoreMaintenanceWithAdminAt(ctx, a.Guards, op.JobID); e != nil {
					t.Error(e)
					return
				}
				if e = enterMySQLRestoreMaintenanceAt(ctx, a.Guards, op.JobID, own); e != nil {
					t.Error(e)
					return
				}
				client, e := mysqlMaintenanceAdminClientAt(ctx, a.Guards, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				client, e = mysqlMaintenanceRestoreClientAt(ctx, a.Guards, op, client)
				if e != nil {
					t.Error(e)
					return
				}
				plan, e := prepareRestoreRehearsalPlanSourceAt(ctx, fs.Plans, a.Backups, fs.Environments, op, false, true, client)
				if e != nil {
					t.Error(e)
					return
				}
				envelope, e := readMySQLRestorePrivilegeEnvelopeAt(fs.Plans, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				c["plan"], c["context"] = plan, envelope.Context
				save()
				var before mysqlRehearsalValidation
				for _, schema := range envelope.Context.Environment.Schemas {
					if schema.Image.Database == db.Name {
						before = schema.Image
					}
				}
				if before.Rows != 3 {
					t.Error("original complete target image missing")
					return
				}
				g, e := readMySQLRestoreMaintenanceAt(a.Guards, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				r, e = readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				wanted := selected
				if outcome == "rollback" {
					wanted.RowSum = core.Hash("explicit wrong expected-image injection in QA only")
				}
				j := mysqlOverwriteJournal{Operation: op, Phase: "prepared", UpdatedAt: core.Now(), Charset: before.CharacterSet, Collation: before.Collation, Before: mysqlWholeImageFingerprint(before), Restore: &mysqlRestoreCutover{Plan: plan, OriginalEventState: g.Original.Events, Validation: &wanted, Data: &mysqlWholeRestoreData{Format: 1, ContextBinding: envelope.Context.Binding, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, Before: before}}}
				if e = saveOverwriteJournal(a.Overwrites, j); e != nil {
					t.Error(e)
					return
				}
				if e = transitionOverwrite(a.Overwrites, &j, "secured"); e != nil {
					t.Error(e)
					return
				}
				j.Backup, e = backupMySQLSnapshotWithClientAt(a.Backups, s, db, core.DatabaseBackup{ID: op.JobID, DatabaseID: db.ID, ServerID: s.ID}, core.MySQLSnapshotTransaction, client)
				if e != nil {
					t.Error(e)
					return
				}
				if e = saveOverwriteJournal(a.Overwrites, j); e != nil {
					t.Error(e)
					return
				}
				if e = transitionOverwrite(a.Overwrites, &j, "backup_ready"); e != nil {
					t.Error(e)
					return
				}
				unlock, e := lockMySQLMaintenanceAuthorityAt(a, s.ID)
				if e != nil {
					t.Error(e)
					return
				}
				defer unlock()
				dataErr := runMySQLWholeRestoreDataAt(ctx, fs, op, client)
				if (dataErr == nil) != (outcome == "commit") {
					t.Error("unexpected data-layer result", dataErr)
					return
				}
				if dataErr != nil {
					c["expected_data_refusal"] = dataErr.Error()
				}
				j, e = readOverwriteJournal(a.Overwrites, op.JobID)
				if e != nil {
					t.Error(e)
					return
				}
				phase := "completed"
				rows := int64(2)
				if outcome == "rollback" {
					phase = "rolled_back"
					rows = 3
				}
				if j.Phase != phase {
					t.Error("original data decision not closed", j.Phase)
					return
				}
				c["data_journal"] = j
				if e = finishMySQLWholeRestoreJobAt(ctx, a, op, nil, func(c context.Context) (core.DatabaseResult, error) {
					return finishMySQLWholeRestoreAt(c, a, op, bootstrap, own, func(context.Context, mysqlRestoreMaintenance) error {
						got, e := wholeFinishNativeApplication(ctx, release, ep.Socket, db.Username, password, db.Name, "SELECT "+mainQ+".read_count();")
						if e != nil || got != map[bool]string{true: "2", false: "3"}[outcome == "commit"] {
							return errors.New("original application routine authorization did not reopen")
						}
						return nil
					})
				}); e != nil {
					t.Error(e)
					return
				}
				ar, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
				if e != nil || ar.Phase != "retired" || ar.Secret != "" {
					t.Error("original admin not retired", e)
					return
				}
				if _, e = wholeFinishNativeApplication(ctx, release, ep.Socket, db.Username, password, db.Name, "INSERT INTO business VALUES(44,'new-after-close');"); e != nil {
					t.Error(e)
					return
				}
				if e = recoverMySQLWholeRestoreDataAt(ctx, fs, &j, mysqlBackupClient{}); e != nil {
					t.Error("closed data tried to reopen clients or replay", e)
					return
				}
				count, e := query("SELECT COUNT(*) FROM " + mainQ + ".business;SELECT COUNT(*) FROM " + mainQ + ".business WHERE id=44;SELECT COUNT(*) FROM " + extQ + ".parent_view;SELECT COUNT(*) FROM " + extQ + ".child;")
				wantCount := "3\n1\n3\n2"
				if rows == 3 {
					wantCount = "4\n1\n4\n2"
				}
				if e != nil || count != wantCount {
					t.Error("new accepted write or external dependency changed", e, count)
					return
				}
				jobFile := filepath.Join(a.Jobs, op.JobID+".json")
				kept, _ := os.ReadFile(jobFile)
				if e = finishMySQLWholeRestoreJobAt(ctx, a, op, nil, func(context.Context) (core.DatabaseResult, error) {
					t.Error("late original replayed")
					return core.DatabaseResult{}, nil
				}); e != nil {
					t.Error(e)
					return
				}
				again, _ := os.ReadFile(jobFile)
				if !reflect.DeepEqual(kept, again) {
					t.Error("pending original rewritten")
					return
				}
				view, e := observeMySQLRestoreCleanupResultAt(ctx, a, op)
				if e != nil {
					t.Error(e)
					return
				}
				wantState := "succeeded"
				if outcome == "rollback" {
					wantState = "failed"
				}
				if view.State != wantState || view.DatabaseStatus != "ready" {
					t.Error("wrong original final decision", view.State)
					return
				}
				c["full_graph_preserved"], c["external_FK_view_preserved"], c["original_application_routine_reopened"], c["new_accepted_write_preserved"], c["administrator_retired_secret_absent"], c["same_original_pending_bytes_unchanged"] = true, true, true, true, true, true
				c["after_business_counts"], c["final_view"], c["passed"] = count, view, true
				safeToStop = true
				save()
			}) {
				report["passed"] = false
				save()
				return
			}
		}
	}
	report["passed"] = !t.Failed() && len(report["cases"].([]map[string]any)) == 4
	save()
}
