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
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMySQLRollbackViewsActualCandidateAndPartialImport(t *testing.T) {
	directSource := os.Getenv("PANEL_M464_DIRECT_SOURCE") == "1" || os.Getenv("PANEL_M464_DIRECT_SOURCE") == "2" || os.Getenv("PANEL_M464_DIRECT_SOURCE") == "3"
	if os.Getenv("PANEL_M463_VIEWS") != "1" && !directSource || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 whole data-layer acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	base := q + "/m463-view-native-v1"
	if directSource {
		base = q + "/m464-view-native-v1"
		if os.Getenv("PANEL_M464_DIRECT_SOURCE") == "2" {
			base = q + "/m464-view-native-v2"
		}
		if os.Getenv("PANEL_M464_DIRECT_SOURCE") == "3" {
			base = q + "/m464-view-native-v3"
		}
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_installed_API": false, "canonical_Root_process_executed": false, "candidate_rehearsal_executed": false, "expected_image_basis": "actual_validated_private_candidate_and_current_maintenance_source", "cases": []map[string]any{}, "full_P0_passed": false}
	save := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	defer save()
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
		for _, outcome := range []string{"rollback"} {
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
					if directSource {
						return
					}
					if safeToStop {
						builtinNativeStop(t, sr, sourceIn, c, save)
					} else {
						c["left_original_source_running_for_observation"] = true
						save()
					}
				}()
				var p mysqlRehearsalPlan
				var query func(string) (string, error)
				var command func(string, []string, io.Reader, io.Writer) error
				dir := filepath.Join(sr, sourceIn.AttemptID)
				if directSource {
					p, query, command = ownedRollbackNativeSource(t, ctx, sr, sourceIn, c, &safeToStop, save)
				} else {
					rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
					if e != nil {
						t.Error(e)
						return
					}
					p, _ = planMySQLRehearsal(sourceIn)

					c["record"], c["budget"] = rec, builtinNativeBudget(t, ctx, p)
					save()
					query = func(sql string) (string, error) {
						return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
					}
					command = func(tool string, args []string, in io.Reader, out io.Writer) error {
						return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
					}
				}

				s := seed.Server
				s.ID = core.ID()
				s.Name = "M463 private data source"
				if directSource {
					s.Name = "M464 private target service"
				}
				db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m463_" + strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_") + "_" + outcome, Status: "ready", Revision: 1, CreatedAt: core.Now()}
				db.Username = "db_" + db.ID[:20]
				ext := "z_" + db.Name
				password := core.ID() + core.ID()
				account := core.DatabaseBackupDefiner{User: db.Username, Host: "localhost"}
				mainQ, extQ := "`"+db.Name+"`", "`"+ext+"`"
				sql := "CREATE DATABASE " + mainQ + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + extQ + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE " + mainQ + ".business(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO " + mainQ + ".business VALUES(1,'café'),(2,'historical');CREATE TABLE " + extQ + ".child(id INT PRIMARY KEY,parent INT,CONSTRAINT fk_parent FOREIGN KEY(parent) REFERENCES " + mainQ + ".business(id));INSERT INTO " + extQ + ".child VALUES(1,1),(2,NULL);CREATE DEFINER='root'@'localhost' VIEW " + extQ + ".parent_view AS SELECT id,label FROM " + mainQ + ".business;CREATE DEFINER='root'@'localhost' FUNCTION " + mainQ + ".read_count() RETURNS INT READS SQL DATA SQL SECURITY DEFINER RETURN (SELECT COUNT(*) FROM " + mainQ + ".business);CREATE DEFINER='root'@'localhost' VIEW " + mainQ + ".local_view AS SELECT id,label FROM " + mainQ + ".business;CREATE TABLE " + mainQ + ".z463_payload(id INT PRIMARY KEY,label VARCHAR(32));INSERT INTO " + mainQ + ".z463_payload VALUES(1,'historical');CREATE USER " + mysqlAccountNoBackslash(account) + " IDENTIFIED BY '" + password + "';GRANT SELECT,INSERT ON " + mainQ + ".* TO " + mysqlAccountNoBackslash(account) + ";GRANT EXECUTE ON FUNCTION " + mainQ + ".read_count TO " + mysqlAccountNoBackslash(account) + " WITH GRANT OPTION;SET GLOBAL event_scheduler=ON;"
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
				if before.Rows != 4 || before.Views != 1 {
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
				if selected.Rows != 3 || selected.Views != 1 {
					t.Fatal("private selected source image missing view/table")
				}
				registry := vb + "/candidate-registry"
				if e = os.Mkdir(registry, 0700); e != nil {
					t.Fatal(e)
				}
				lifecycle := mysqlWholeRestoreLifecycleFS{Data: fs, Registry: registry}
				candidateRecord, e := rehearseMySQLRestorePlanWithEnvironmentAt(ctx, fs.Plans, registry, a.Backups, fs.Environments, plan)
				c["candidate_record"] = candidateRecord
				if e != nil {
					c["candidate_error"] = e.Error()
					save()
					t.Fatal(e)
				}
				candidateSHA, e := saveMySQLWholeRestoreCandidateViewsAt(ctx, lifecycle, plan, candidateRecord, client)
				if e != nil {
					t.Fatal(e)
				}
				c["actual_candidate_SHA256"], c["actual_capture_succeeded"] = candidateSHA, true
				c["candidate_rehearsal_executed"], report["candidate_rehearsal_executed"] = true, true
				wanted := *candidateRecord.Validation
				if wanted != selected {
					t.Fatal("actual private candidate differs from original selected image")
				}
				cp, _ := planMySQLRehearsal(plan.Request)
				c["candidate_live_budget"] = builtinNativeBudget(t, ctx, cp)
				save()
				candidateCleanup := map[string]any{}
				builtinNativeStop(t, registry, plan.Request, candidateCleanup, func() { c["candidate_cleanup"] = candidateCleanup; save() })
				if candidateCleanup["cleanup_phase"] != "completed" {
					t.Fatal("original candidate not cleaned up")
				}
				j := mysqlOverwriteJournal{Operation: op, Phase: "prepared", UpdatedAt: core.Now(), Charset: before.CharacterSet, Collation: before.Collation, Before: mysqlWholeImageFingerprint(before), Restore: &mysqlRestoreCutover{Plan: plan, OriginalEventState: g.Original.Events, Validation: &wanted, Data: &mysqlWholeRestoreData{Format: 2, CandidateSHA: candidateSHA, ContextBinding: envelope.Context.Binding, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, Before: before}}}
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
				partialOnce := true
				partialClient := client
				partialClient.command = func(tool string, args []string, input io.Reader, out io.Writer) error {
					if !partialOnce || tool != "mysql" || !reflect.DeepEqual(args, []string{"--binary-mode", "--local-infile=0"}) {
						return client.command(tool, args, input, out)
					}
					partialOnce = false
					raw, e := io.ReadAll(io.LimitReader(input, 4<<20))
					if e != nil {
						return e
					}
					cut := strings.Index(string(raw), "INSERT INTO `z463_payload`")
					if cut < 1 || !strings.Contains(string(raw[:cut]), "CREATE VIEW `local_view`") {
						return errors.New("QA original archive has no exact partial placeholder boundary")
					}
					if e = client.command(tool, args, strings.NewReader(string(raw[:cut])), out); e != nil {
						return e
					}
					got, e := own(ctx, "SELECT COUNT(*) FROM "+mainQ+".z463_payload;SELECT JSON_ARRAY(TABLE_SCHEMA,TABLE_NAME,VIEW_DEFINITION,SECURITY_TYPE,CHECK_OPTION,DEFINER) FROM information_schema.VIEWS WHERE BINARY TABLE_SCHEMA=BINARY "+mysqlUTF8Literal(db.Name)+" AND TABLE_NAME='local_view';\n")
					if e != nil || !strings.HasPrefix(got, "0\n") || !strings.Contains(got, r.Administrator.User+"@localhost") {
						return errors.New("QA partial SQL did not create exact owned placeholder: " + got)
					}
					if client.maintenance.fence(ctx) == nil {
						return errors.New("strict normal client failed to reject placeholder")
					}
					c["actual_partial_SQL"], c["strict_default_refused_placeholder"], c["archive_original_SHA256"] = got, true, op.Backup.SHA256
					save()
					return errors.New("explicit package-private QA EOF before first payload INSERT; original archive unchanged")
				}
				var dataErr error
				if seed.Server.ReleaseID == "mysql-8.0.46" {
					c["rollback_path"] = "same_client_import_error"
					dataErr = runMySQLWholeRestoreDataAt(ctx, fs, op, partialClient)
				} else {
					c["rollback_path"] = "new_recovery_client_before_default_fence"
					if e = transitionOverwrite(a.Overwrites, &j, "importing"); e != nil {
						t.Fatal(e)
					}
					selectedFile, _, e := openVerifiedBackup(ctx, a.Backups, op.Backup)
					if e != nil {
						t.Fatal(e)
					}
					_, charset, collation, mode, _, _ := mySQLRehearsalSchemaConditions(plan.Request)
					partialErr := importMySQLWholeRestoreFile(partialClient, selectedFile, db.Name, charset, collation, mode)
					selectedFile.Close()
					if partialErr == nil || partialOnce {
						t.Fatal("partial boundary not executed")
					}
					recovery, e := wholeMySQLRestoreRecoveryClientAt(ctx, fs, j)
					if e != nil {
						t.Fatal(e)
					}
					if recovery.maintenance.rollback == nil {
						t.Fatal("recovery constructor lost original scope")
					}
					dataErr = errors.Join(partialErr, recoverMySQLWholeRestoreDataAt(ctx, fs, &j, recovery))
				}
				if dataErr != nil {
					c["data_error"] = dataErr.Error()
					save()
				}
				if partialOnce || c["strict_default_refused_placeholder"] != true {
					t.Fatal("original partial SQL gate not observed")
				}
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
	report["passed"] = !t.Failed() && len(report["cases"].([]map[string]any)) == 2
	save()
}

// Close only the original QA source after the single-instance admission
// rejection. The failed producer/result/plan remain immutable; no candidate,
// data journal, SQL replay, password or revision is manufactured here.
func TestMySQLRollbackViewsActualCloseOriginalAdmissionFailure(t *testing.T) {
	if os.Getenv("PANEL_M463_CLOSE_ORIGINAL") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit original owned admission-failure source cleanup")
	}
	const base = "/var/lib/panel-m410-qa/m463-view-native-v1"
	raw, e := os.ReadFile(base + "/result.json")
	if e != nil || core.Hash(string(raw)) != "2884e943d4c8d9093c1c9eee899a8cc0afc9dc23f555c468a352cc9bc0a5442c" {
		t.Fatal("original failed result differs", e)
	}
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Operation      core.DatabaseOperation    `json:"operation"`
			Request        mysqlRehearsalRequest     `json:"request"`
			Record         mysqlRehearsalRecord      `json:"record"`
			Plan           mysqlRestoreRehearsalPlan `json:"plan"`
			CandidateError string                    `json:"candidate_error"`
		} `json:"cases"`
	}
	if json.Unmarshal(raw, &original) != nil || original.Passed || len(original.Cases) != 1 || original.Cases[0].CandidateError != "实际隔离演练单元仍运行或启动/停止中，未启动第二个实例" {
		t.Fatal("not original admission rejection")
	}
	x := original.Cases[0]
	op := x.Operation
	vb := base + "/mysql-8-0-46-rollback"
	fs := mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: mysqlMaintenanceAuthorityFS{State: vb + "/state", Jobs: vb + "/jobs", Guards: vb + "/guards", Overwrites: vb + "/overwrites", Config: vb + "/config", Backups: vb + "/archives"}, Plans: vb + "/plans", Environments: vb + "/environments"}, Registry: vb + "/candidate-registry"}
	a := fs.Data.Authority
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	fence := func() error {
		out, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "panel-m463-native-v1.service", "-p", "MainPID,ControlPID,ControlGroup,InvocationID").Output()
		if e != nil || !strings.Contains(string(out), "MainPID=0\n") || !strings.Contains(string(out), "ControlPID=0\n") || !strings.Contains(string(out), "ControlGroup=\n") || !strings.Contains(string(out), "InvocationID=133caa713cab458580b4e91c20a5649f\n") {
			return errors.New("original QA producer/cgroup not terminal")
		}
		return nil
	}
	if e = fence(); e != nil {
		t.Fatal(e)
	}
	unlock, e := lockMySQLMaintenanceAuthorityAt(a, op.Server.ID)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if _, e = readOverwriteJournal(a.Overwrites, op.JobID); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original may have started data work", e)
	}
	if _, e = rehearsalPrivateBytes(fs.Data.Plans, op.JobID+".candidate.json", mysqlWholeCandidateMaxBytes); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("candidate already exists", e)
	}
	plan, e := readRestoreRehearsalPlanAt(fs.Data.Plans, op.JobID)
	if e != nil || !reflect.DeepEqual(plan, x.Plan) {
		t.Fatal("original plan changed", e)
	}
	p, e := planMySQLRehearsal(x.Request)
	if e != nil {
		t.Fatal(e)
	}
	observed, e := observeMySQLRehearsal(ctx, p, x.Record)
	if e != nil || !reflect.DeepEqual(observed, x.Record) {
		t.Fatal("original source identity changed", e)
	}
	sourceRegistry := vb + "/source"
	dir := filepath.Join(sourceRegistry, x.Request.AttemptID)
	bootstrap := func(_ context.Context, sql string) (string, error) {
		return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
	}
	own := func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, a.Guards, op.JobID, sql)
	}
	client, e := wholeMySQLRestoreClientAt(ctx, a, op)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyRestoreEnvironmentCurrentAt(ctx, fs.Data.Plans, fs.Data.Environments, plan, client); e != nil {
		t.Fatal("source image/authorization not original", e)
	}
	authority, e := readMySQLMaintenanceClosedDataAt(a, op)
	if e != nil || authority.Journal != nil || authority.Decision.Outcome != "original_preserved" {
		t.Fatal("original private source has no preserved decision", e)
	}
	handles, e := holdMySQLMaintenanceArchives(ctx, a.Backups, authority)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for _, f := range handles {
			f.Close()
		}
	}()
	if e = fence(); e != nil {
		t.Fatal(e)
	}
	if e = releaseMySQLRestoreMaintenanceAt(ctx, a.Guards, op.JobID, authority.Decision, own); e != nil {
		t.Fatal(e)
	}
	admin, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = mysqlMaintenanceAdminOriginalSource(ctx, admin, bootstrap); e != nil {
		t.Fatal("original root and complete account/auth state not reopened", e)
	}
	if e = retireMySQLMaintenanceAdminSourceAt(ctx, a.Guards, op.JobID, authority.Decision, bootstrap, own); e != nil {
		t.Fatal(e)
	}
	admin, e = readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e != nil || admin.Phase != "retired" || admin.Secret != "" {
		t.Fatal("original admin still present", e)
	}
	counts, e := bootstrap(ctx, "SELECT COUNT(*) FROM `m463_8_0_46_rollback`.business;SELECT COUNT(*) FROM `m463_8_0_46_rollback`.z463_payload;SELECT COUNT(*) FROM `m463_8_0_46_rollback`.local_view;")
	if e != nil || counts != "3\n1\n3" {
		t.Fatal("original source data changed", counts, e)
	}
	result := map[string]any{"passed_private_cleanup": false, "original_failure_SHA256": core.Hash(string(raw)), "operation": op, "native_record": x.Record, "original_root_and_complete_auth_restored": true, "original_application_password_login_proven": false, "source_data": counts, "administrator_retired_secret_absent": true, "normal_restore_passed": false, "new_product_jobs": 0}
	save := func() {
		if e := writeJSON(base+"/original-admission-source-closure.json", result); e != nil {
			t.Error(e)
		}
	}
	if _, e = os.Lstat(base + "/original-admission-source-closure.json"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("observe original cleanup receipt only")
	}
	save()
	builtinNativeStop(t, sourceRegistry, x.Request, result, save)
	if result["cleanup_phase"] != "completed" {
		t.Fatal("original source cleanup incomplete")
	}
	kept, e := os.ReadFile(base + "/result.json")
	if e != nil || !reflect.DeepEqual(kept, raw) {
		t.Fatal("failed producer history changed", e)
	}
	result["passed_private_cleanup"] = true
	save()
}

func TestMySQLRollbackViewsActualCloseOriginalBeforeDataFailure(t *testing.T) {
	if os.Getenv("PANEL_M464_CLOSE_ORIGINAL") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit original M464 pre-data QA source closure")
	}
	const base = "/var/lib/panel-m410-qa/m464-view-native-v2"
	raw, e := os.ReadFile(base + "/result.json")
	if e != nil || core.Hash(string(raw)) != "7fe5ade48b273f47b03fa6982f1c853b5b8fc0f810e1e2aeab9d87dcbeb9f399" {
		t.Fatal("original failure changed", e)
	}
	var old struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Operation core.DatabaseOperation    `json:"operation"`
			Request   mysqlRehearsalRequest     `json:"request"`
			Plan      mysqlRestoreRehearsalPlan `json:"plan"`
			UUID      string                    `json:"source_UUID"`
			Intent    struct {
				Unit   string `json:"unit"`
				Socket string `json:"socket"`
				State  string `json:"state"`
			} `json:"source_intent"`
			Live     map[string]string `json:"source_live"`
			Captured bool              `json:"actual_capture_succeeded"`
		} `json:"cases"`
	}
	if json.Unmarshal(raw, &old) != nil || old.Passed || len(old.Cases) != 1 || !old.Cases[0].Captured {
		t.Fatal("not original captured/pre-data failure")
	}
	x := old.Cases[0]
	op := x.Operation
	vb := base + "/mysql-8-0-46-rollback"
	fs := mysqlWholeRestoreDataFS{Authority: mysqlMaintenanceAuthorityFS{State: vb + "/state", Jobs: vb + "/jobs", Guards: vb + "/guards", Overwrites: vb + "/overwrites", Config: vb + "/config", Backups: vb + "/archives"}, Plans: vb + "/plans", Environments: vb + "/environments"}
	a := fs.Authority
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	properties := func(unit string) map[string]string {
		b, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID,ControlPID,ControlGroup,InvocationID,ActiveState").Output()
		if e != nil {
			t.Fatal(e)
		}
		m := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if ok {
				m[k] = v
			}
		}
		return m
	}
	p := properties("panel-m464-native-v2.service")
	if p["MainPID"] != "0" || p["ControlPID"] != "0" || p["ControlGroup"] != "" || p["InvocationID"] != "8adf5953583b43368e528f9dec71f503" {
		t.Fatal("original producer not terminal")
	}
	if !strings.HasPrefix(x.Intent.Unit, "panel-m464-target-") || !strings.HasSuffix(x.Intent.Unit, ".service") {
		t.Fatal("foreign source unit")
	}
	p = properties(x.Intent.Unit)
	if p["MainPID"] != x.Live["MainPID"] || p["InvocationID"] != x.Live["InvocationID"] || p["ActiveState"] != "active" {
		t.Fatal("original target generation changed")
	}
	unlock, e := lockMySQLMaintenanceAuthorityAt(a, op.Server.ID)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	j, e := readOverwriteJournal(a.Overwrites, op.JobID)
	if e != nil || j.Phase != "backup_ready" || j.Restore.Data.Preservation != nil || j.Imported.Sum != "" {
		t.Fatal("original source may have started data replacement", e)
	}
	plan, e := readRestoreRehearsalPlanAt(fs.Plans, op.JobID)
	if e != nil || !reflect.DeepEqual(plan, x.Plan) {
		t.Fatal("original plan differs", e)
	}
	client, e := wholeMySQLRestoreRecoveryClientAt(ctx, fs, j)
	if e != nil {
		t.Fatal(e)
	}
	ep, e := observeMySQLMaintenanceEndpoint(ctx, func(_ context.Context, sql string) (string, error) { return client.query(sql) })
	if e != nil || ep.UUID != x.UUID || ep.Socket != x.Intent.Socket {
		t.Fatal("original actual endpoint differs", e)
	}
	if e = recoverMySQLWholeRestoreDataAt(ctx, fs, &j, client); e != nil {
		t.Fatal("original pre-data preservation failed", e)
	}
	if j.Phase != "rolled_back" || !mysqlWholeRestoreDataPreserved(j) {
		t.Fatal("original preserved decision absent")
	}
	authority, e := readMySQLMaintenanceClosedDataAt(a, op)
	if e != nil || authority.Decision.Outcome != "original_preserved" {
		t.Fatal("not original preserved authority", e)
	}
	handles, e := holdMySQLMaintenanceArchives(ctx, a.Backups, authority)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for _, f := range handles {
			f.Close()
		}
	}()
	own := func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, a.Guards, op.JobID, sql)
	}
	if e = releaseMySQLRestoreMaintenanceAt(ctx, a.Guards, op.JobID, authority.Decision, own); e != nil {
		t.Fatal(e)
	}
	r, _ := runtimecatalog.Find(op.Server.ReleaseID)
	cfg := filepath.Join(vb, "source", x.Request.AttemptID, "root.cnf")
	bootstrap := func(_ context.Context, sql string) (string, error) {
		cmd := exec.CommandContext(ctx, r.CLI(), "--defaults-extra-file="+cfg, "--batch", "--skip-column-names", "--raw")
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C"}, mysqlEnv(r)...)
		cmd.Stdin = strings.NewReader(sql)
		out := &boundedBuffer{max: 256 << 10}
		stderr := &boundedBuffer{max: 4096}
		cmd.Stdout, cmd.Stderr = out, stderr
		if e := cmd.Run(); e != nil {
			return "", errors.New(stderr.String())
		}
		if out.truncated {
			return "", errors.New("original source readonly result truncated")
		}
		return strings.TrimSpace(out.String()), nil
	}
	admin, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = mysqlMaintenanceAdminOriginalSource(ctx, admin, bootstrap); e != nil {
		t.Fatal("original auth/root not restored", e)
	}
	if e = retireMySQLMaintenanceAdminSourceAt(ctx, a.Guards, op.JobID, authority.Decision, bootstrap, own); e != nil {
		t.Fatal(e)
	}
	admin, e = readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e != nil || admin.Phase != "retired" || admin.Secret != "" {
		t.Fatal("original admin remains", e)
	}
	counts, e := bootstrap(ctx, "SELECT COUNT(*) FROM `m463_8_0_46_rollback`.business;SELECT COUNT(*) FROM `m463_8_0_46_rollback`.z463_payload;SELECT COUNT(*) FROM `m463_8_0_46_rollback`.local_view;")
	if e != nil || counts != "3\n1\n3" {
		t.Fatal("original source data differs", e, counts)
	}
	result := map[string]any{"passed_private_closure": false, "original_failure_SHA256": core.Hash(string(raw)), "original_source_unit": x.Intent.Unit, "preserved_before_replacement": true, "archive_SQL_replayed": false, "original_auth_restored": true, "application_password_login_proven": false, "source_data": counts, "administrator_retired_secret_absent": true, "normal_restore_passed": false, "new_product_jobs": 0}
	out := base + "/original-before-data-source-closure.json"
	if _, e = os.Lstat(out); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("existing closure must be observed")
	}
	save := func() {
		if e := writeJSON(out, result); e != nil {
			t.Error(e)
		}
	}
	save()
	p = properties(x.Intent.Unit)
	if p["MainPID"] != x.Live["MainPID"] || p["InvocationID"] != x.Live["InvocationID"] {
		t.Fatal("target changed before stop")
	}
	if e = exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", x.Intent.Unit).Run(); e != nil {
		t.Fatal(e)
	}
	p = properties(x.Intent.Unit)
	if p["MainPID"] != "0" || p["ControlPID"] != "0" || p["ControlGroup"] != "" {
		t.Fatal("original target cgroup not empty")
	}
	kept, e := os.ReadFile(base + "/result.json")
	if e != nil || !reflect.DeepEqual(kept, raw) {
		t.Fatal("original failure overwritten", e)
	}
	result["passed_private_closure"], result["source_stop_receipt"], result["source_state_retained"] = true, p, true
	save()
}
