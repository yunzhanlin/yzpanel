//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Retained source archives are read only. The original random QA schema and
// definer may be recreated only after absence checks and a fresh ownership claim.
// These checks never restore into a registered business database or queue a job.
func TestMySQLRestoreRehearsalActualExplicitLegacyConditions(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_LEGACY_PLAN_QA") != "m401-owned-v1" {
		t.Skip("explicit own Debian12 retained-archive test required")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	const base = q + "/m401-explicit-legacy-v1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original producer already exists; do not replay")
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 650*time.Second)
	defer cancel()
	report := map[string]any{"started_at": core.Now(), "source_only": true, "normal_restore_API_integrated": false, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(base+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	var previous struct {
		Cases  []actualMySQLBackupCase `json:"cases"`
		Passed bool                    `json:"passed"`
	}
	raw, e := os.ReadFile(q + "/m395-real-backups-v1/actual-result.json")
	if e != nil || json.Unmarshal(raw, &previous) != nil || !previous.Passed {
		t.Fatal("original dual-version archive evidence missing", e)
	}
	var inputs []struct {
		Server core.DatabaseServer `json:"server"`
	}
	raw, e = os.ReadFile(q + "/m395-actual-sources.private.json")
	if e != nil || json.Unmarshal(raw, &inputs) != nil {
		t.Fatal(e)
	}
	for _, c := range previous.Cases {
		if c.Mode != core.MySQLSnapshotReadLock {
			continue
		}
		if c.Legacy == nil || c.Legacy.Provenance != nil {
			t.Fatal("original nil-provenance archive absent")
		}
		var server core.DatabaseServer
		for _, i := range inputs {
			if i.Server.ID == c.Backup.ServerID {
				server = i.Server
			}
		}
		if !t.Run(c.ReleaseID+"-nil-source", func(t *testing.T) {
			item := map[string]any{"release": c.ReleaseID, "archive_kind": "retained_original_legacy_format_simulation"}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			runMySQLRestoreLegacyNative(t, ctx, base+"/"+c.ReleaseID, q+"/m395-real-backups-v1", mysqlRehearsalRequest{Server: server, Database: c.Database, Backup: *c.Legacy}, "", item, persist)
		}) {
			return
		}
	}
	var complex struct {
		Request mysqlRehearsalRequest `json:"request"`
		Passed  bool                  `json:"negative_check_passed"`
		Claim   struct {
			User string `json:"definer_user"`
		} `json:"source_claim"`
	}
	raw, e = os.ReadFile(q + "/m400-object-discovery-v1-result.json")
	if e != nil || json.Unmarshal(raw, &complex) != nil || !complex.Passed || complex.Request.Backup.Provenance == nil || complex.Request.Backup.Provenance.StoredObjectsJSON != "" || !strings.HasPrefix(complex.Claim.User, "m400u_") {
		t.Fatal("original unknown-object archive evidence missing", e)
	}
	t.Run("mysql-8.4.11-unknown-object-inventory", func(t *testing.T) {
		item := map[string]any{"release": complex.Request.Server.ReleaseID, "archive_kind": "retained_original_unknown_object_inventory_simulation"}
		report["cases"] = append(report["cases"].([]map[string]any), item)
		persist()
		runMySQLRestoreLegacyNative(t, ctx, base+"/complex", q+"/m400-object-discovery-v1/backups", complex.Request, complex.Claim.User, item, persist)
	})
}

func runMySQLRestoreLegacyNative(t *testing.T, ctx context.Context, base, backups string, original mysqlRehearsalRequest, definerUser string, item map[string]any, persist func()) {
	t.Helper()
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	s, db, b := original.Server, original.Database, original.Backup
	if !core.ValidDatabaseServer(s) || !core.ValidDatabaseName(db.Name) || !(strings.HasPrefix(db.Name, "m395_") || strings.HasPrefix(db.Name, "m400_")) {
		t.Fatal("unbound QA identity")
	}
	meta := filepath.Join(backups, s.ID, b.ID+".json")
	beforeMeta, e := os.ReadFile(meta)
	if e != nil {
		t.Fatal(e)
	}
	file, actual, e := openVerifiedBackup(ctx, backups, b)
	if e != nil {
		t.Fatal(e)
	}
	file.Close()
	if !core.SameDatabaseBackup(actual, b) {
		t.Fatal("original backup changed")
	}
	owner := core.ID()
	lateUser := "m401late_" + core.ID()[:16]
	createdDB, createdDefiner, createdLate := false, false, false
	item["source_claim"] = map[string]any{"database": db, "definer_user": definerUser, "late_user": lateUser, "owner_marker": owner, "phase": "before_create"}
	if e = writeJSON(base+"/source-claim.json", item["source_claim"]); e != nil {
		t.Fatal(e)
	}
	persist()
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if createdDB {
			_, e := mysqlQuery(clean, s, "DROP DATABASE `"+db.Name+"`;\n")
			item["source_database_dropped"] = e == nil
			if e != nil {
				t.Error(e)
			}
		}
		for _, u := range []struct {
			name    string
			created bool
		}{{definerUser, createdDefiner}, {lateUser, createdLate}} {
			if u.created {
				_, e := mysqlQuery(clean, s, "DROP USER '"+u.name+"'@'localhost';\n")
				item[u.name+"_dropped"] = e == nil
				if e != nil {
					t.Error(e)
				}
			}
		}
		afterMeta, e := os.ReadFile(meta)
		f, _, verifyErr := openVerifiedBackup(clean, backups, b)
		if f != nil {
			f.Close()
		}
		item["original_archive_and_metadata_unchanged"] = e == nil && string(beforeMeta) == string(afterMeta) && verifyErr == nil
		if item["original_archive_and_metadata_unchanged"] != true {
			t.Error("archive or unknown historical fields changed", e, verifyErr)
		}
		persist()
	}()
	query := func(sql string) string {
		t.Helper()
		got, e := mysqlQuery(ctx, s, sql)
		if e != nil {
			t.Fatal(e)
		}
		return got
	}
	if query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n") != "0" {
		t.Fatal("QA source name already exists")
	}
	for _, u := range []string{definerUser, lateUser} {
		if u != "" && query("SELECT COUNT(*) FROM mysql.user WHERE BINARY User=BINARY "+mysqlUTF8Literal(u)+" AND Host='localhost';\n") != "0" {
			t.Fatal("QA account already exists")
		}
	}
	query("CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n")
	createdDB = true
	query("CREATE TABLE `" + db.Name + "`.current_owner(token CHAR(32) PRIMARY KEY);INSERT INTO `" + db.Name + "`.current_owner VALUES('" + owner + "');\n")
	if definerUser != "" {
		query("CREATE USER '" + definerUser + "'@'localhost' ACCOUNT LOCK;\n")
		createdDefiner = true
	}
	op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s, Database: db, Backup: b}
	plans, rehearsals := base+"/plans", base+"/rehearsals"
	if _, e = prepareRestoreRehearsalPlanAt(ctx, plans, backups, op, false); e == nil {
		t.Fatal("unknown source accepted without confirmation")
	}
	first, e := prepareRestoreRehearsalPlanAt(ctx, plans, backups, op, true)
	if e != nil {
		t.Fatal(e)
	}
	item["plan"] = first
	persist()
	path := filepath.Join(plans, op.JobID+".json")
	beforePlan, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if first.Request.Legacy == nil || first.Request.Legacy.CharacterSet != "utf8mb4" {
		t.Fatal("current target schema not bound")
	}
	// Drift after publication must not silently replace the original decision.
	query("ALTER DATABASE `" + db.Name + "` CHARACTER SET latin1 COLLATE latin1_swedish_ci;CREATE USER '" + lateUser + "'@'localhost' ACCOUNT LOCK;\n")
	createdLate = true
	again, e := prepareRestoreRehearsalPlanAt(ctx, plans, backups, op, true)
	if e != nil {
		t.Fatal(e)
	}
	afterPlan, e := os.ReadFile(path)
	if e != nil || string(beforePlan) != string(afterPlan) || first.Request.AttemptID != again.Request.AttemptID {
		t.Fatal("observation refreshed original plan", e)
	}
	for _, a := range again.Request.Legacy.AccountNames {
		if a.User == lateUser {
			t.Fatal("late account added to original plan")
		}
	}
	if _, e = prepareRestoreRehearsalPlanAt(ctx, plans, backups, op, false); e == nil {
		t.Fatal("changed confirmation accepted")
	}
	changed := op
	changed.Backup.SHA256 = core.Hash("different original archive")
	if _, e = prepareRestoreRehearsalPlanAt(ctx, plans, backups, changed, true); e == nil {
		t.Fatal("changed original archive accepted")
	}
	item["original_plan_SHA256"] = core.Hash(string(beforePlan))
	item["post_plan_drift_did_not_refresh"] = true
	item["changed_confirmation_and_archive_rejected"] = true
	persist()
	in := first.Request
	rec, e := importMySQLRehearsalAt(ctx, rehearsals, backups, in)
	item["phase"], item["import_error"], item["validation"], item["definer_copies"] = rec.Phase, fmt.Sprint(e), rec.Validation, rec.DefinerCopies
	persist()
	if rec.StateIdentity != nil {
		defer func() {
			clean, cancel := context.WithTimeout(context.Background(), 70*time.Second)
			defer cancel()
			if e := stopMySQLRehearsalAt(clean, rehearsals, in); e != nil {
				t.Error(e)
				return
			}
			result, e := cleanupMySQLRehearsalAt(clean, rehearsals, in, nil)
			item["private_cleanup_phase"], item["private_cleanup_error"] = result.Phase, fmt.Sprint(e)
			persist()
			if e != nil {
				t.Error(e)
			}
		}()
	}
	if e != nil || rec.Phase != "validated" || rec.Validation == nil {
		t.Fatal("explicit legacy conditions did not validate retained SQL", e)
	}
	p, _ := planMySQLRehearsal(in)
	dir := filepath.Join(rehearsals, in.AttemptID)
	stage := func(sql string) string {
		t.Helper()
		got, e := mysqlRehearsalQuery(ctx, dir, p, true, sql)
		if e != nil {
			t.Fatal(e)
		}
		return got
	}
	prefix := "`" + db.Name + "`."
	if definerUser == "" {
		if rec.Validation.Rows != 3 || rec.Validation.BaseTables != 4 || rec.Validation.NonTransactionalTables != 1 || rec.Validation.CharacterSet != "utf8mb4" || in.Backup.Provenance != nil {
			t.Fatal("unknown source invented history or lost data", rec.Validation)
		}
		if stage("SET NAMES utf8mb4;SELECT label FROM "+prefix+"txn WHERE id=1;\n") != "café" {
			t.Fatal("legacy encoded row changed")
		}
		item["legacy_cafe_row_preserved"] = true
	} else {
		v := rec.Validation
		if v.Rows != 6 || v.Views != 2 || v.Routines != 2 || v.Triggers != 1 || v.Events != 1 || in.Backup.Provenance.StoredObjectsJSON != "" {
			t.Fatal("unknown object inventory guessed or objects lost", v)
		}
		behavior := stage("SELECT id,label,bumped FROM " + prefix + "v_nested ORDER BY id;CALL " + prefix + "add_row(3,'legacy-third');SELECT base_id,actor FROM " + prefix + "audit WHERE base_id=3;\n")
		if behavior != "1\tfirst\t8\n2\tsecond\t9\n3\t"+definerUser+"@localhost" {
			t.Fatal("legacy nonroot object behavior changed", behavior)
		}
		item["private_view_function_procedure_trigger_behavior"] = behavior
		if stage("SELECT account_locked FROM mysql.user WHERE User='"+definerUser+"' AND Host='localhost';SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA='"+db.Name+"';SELECT @@event_scheduler,@@skip_networking;\n") != "Y\nDISABLED\nOFF\t1" {
			t.Fatal("private copy, event or networking changed")
		}
		item["source_definer_still_locked_without_global_privileges"] = query("SELECT account_locked,Select_priv,Super_priv FROM mysql.user WHERE User='"+definerUser+"' AND Host='localhost';\n") == "Y\tN\tN"
		if item["source_definer_still_locked_without_global_privileges"] != true {
			t.Fatal("target account changed by private rehearsal")
		}
	}
	if query("SELECT token FROM "+prefix+"current_owner;\n") != owner {
		t.Fatal("normal target was overwritten by isolated import")
	}
	item["normal_target_owner_unchanged"] = true
	persist()
}
