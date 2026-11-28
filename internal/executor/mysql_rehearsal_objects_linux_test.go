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

// Discovery is a negative native check: a missing nonroot definer must not be
// silently rewritten to root or reported as a validated business restore.
func TestMySQLRehearsalActualMissingDefinerRefusesValidation(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_OBJECT_DISCOVERY") != "m400-own-debian12-v1" {
		t.Skip("explicit old negative source producer required")
	}
	runMySQLStoredObjectNativeCase(t, "mysql-8.4.11", "/var/lib/panel-m333-qa/m400-object-discovery-v1", false)
}
func TestMySQLRehearsalActualStoredObjectsWithBoundDefiners(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_OBJECT_DISCOVERY") != "m400-own-debian12-positive-v1" {
		t.Skip("explicit own positive source producer required")
	}
	root := "/var/lib/panel-m333-qa/m400-object-positive-v1"
	if _, e := os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original positive producer exists; no replay")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, release := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		t.Run(release, func(t *testing.T) { runMySQLStoredObjectNativeCase(t, release, root+"/"+release, true) })
	}
}
func runMySQLStoredObjectNativeCase(t *testing.T, release, base string, positive bool) {
	host, _ := os.Hostname()
	q := "/var/lib/panel-m333-qa"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("old producer exists; no replay")
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	var inputs []struct {
		Server core.DatabaseServer `json:"server"`
	}
	raw, e := os.ReadFile(q + "/m395-actual-sources.private.json")
	if e != nil || json.Unmarshal(raw, &inputs) != nil {
		t.Fatal(e)
	}
	report := map[string]any{"started_at": core.Now(), "scope": "negative native missing-definer discovery; no positive restore support claim", "installed_API_tested": false, "complex_object_restore_supported": false}
	persist := func() {
		t.Helper()
		if e := writeJSON(base+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	if positive {
		report["scope"] = "actual stored object import, locked same-identity private definers and behavior; no installed API claim"
	}
	persist()
	defer func() {
		report["finished_at"] = core.Now()
		if positive {
			report["positive_check_passed"] = !t.Failed()
		} else {
			report["negative_check_passed"] = !t.Failed()
		}
		persist()
	}()
	var server core.DatabaseServer
	for _, i := range inputs {
		if i.Server.ReleaseID == release {
			server = i.Server
		}
	}
	if !core.ValidDatabaseServer(server) {
		t.Fatal("missing original exact source")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 260*time.Second)
	defer cancel()
	db := core.Database{ID: core.ID(), ServerID: server.ID, Name: "m400_" + core.ID()[:16], Status: "ready", CreatedAt: core.Now()}
	user := "m400u_" + core.ID()[:16]
	owner := core.ID()
	prefix := "`" + db.Name + "`."
	account := "'" + user + "'@'localhost'"
	definer := "`" + user + "`@`localhost`"
	createdDB, createdUser := false, false
	claim := map[string]any{"server": server, "database": db, "definer_user": user, "definer_host": "localhost", "owner_marker": owner, "phase": "before_create"}
	if e = writeJSON(base+"/source-claim.json", claim); e != nil {
		t.Fatal(e)
	}
	report["source_claim"] = claim
	persist()
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out := map[string]any{}
		if createdDB {
			_, e := mysqlQuery(cleanCtx, server, "DROP DATABASE `"+db.Name+"`;\n")
			out["database_dropped"] = e == nil
			if e != nil {
				t.Error("owned source DB cleanup", e)
			}
		}
		if createdUser {
			_, e := mysqlQuery(cleanCtx, server, "DROP USER "+account+";\n")
			out["locked_account_dropped"] = e == nil
			if e != nil {
				t.Error("owned locked account cleanup", e)
			}
		}
		report["source_cleanup"] = out
		persist()
	}()
	query := func(sql string) string {
		t.Helper()
		v, e := mysqlQuery(ctx, server, sql)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	if query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n") != "0" || query("SELECT COUNT(*) FROM mysql.user WHERE User='"+user+"' AND Host='localhost';\n") != "0" {
		t.Fatal("same-name resource already exists")
	}
	query("CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n")
	createdDB = true
	query("CREATE USER " + account + " ACCOUNT LOCK;\n")
	createdUser = true
	query("GRANT SELECT,INSERT,UPDATE,DELETE,EXECUTE,TRIGGER,EVENT ON `" + db.Name + "`.* TO " + account + ";\n")
	query("CREATE TABLE " + prefix + "qa_owner(token CHAR(32) PRIMARY KEY) ENGINE=InnoDB;INSERT INTO " + prefix + "qa_owner VALUES('" + owner + "');CREATE TABLE " + prefix + "base(id INT PRIMARY KEY,label VARCHAR(40)) ENGINE=InnoDB;CREATE TABLE " + prefix + "audit(id INT AUTO_INCREMENT PRIMARY KEY,base_id INT,actor VARCHAR(100)) ENGINE=InnoDB;CREATE TABLE " + prefix + "child(id INT PRIMARY KEY,base_id INT,CONSTRAINT fk_m400 FOREIGN KEY(base_id) REFERENCES " + prefix + "base(id)) ENGINE=InnoDB;\n")
	query("CREATE DEFINER=" + definer + " FUNCTION " + prefix + "bump(x INT) RETURNS INT DETERMINISTIC NO SQL SQL SECURITY DEFINER RETURN x+7;\n")
	query("DELIMITER //\nCREATE DEFINER=" + definer + " PROCEDURE " + prefix + "add_row(IN x INT,IN label_in VARCHAR(40)) SQL SECURITY DEFINER BEGIN INSERT INTO " + prefix + "base VALUES(x,label_in); END//\nCREATE DEFINER=" + definer + " TRIGGER " + prefix + "after_base AFTER INSERT ON " + prefix + "base FOR EACH ROW BEGIN INSERT INTO " + prefix + "audit(base_id,actor) VALUES(NEW.id,CURRENT_USER()); END//\nDELIMITER ;\n")
	query("CREATE ALGORITHM=UNDEFINED DEFINER=" + definer + " SQL SECURITY DEFINER VIEW " + prefix + "v_base AS SELECT id,label," + prefix + "bump(id) AS bumped FROM " + prefix + "base;CREATE ALGORITHM=UNDEFINED DEFINER=" + definer + " SQL SECURITY DEFINER VIEW " + prefix + "v_nested AS SELECT id,label,bumped FROM " + prefix + "v_base;CREATE DEFINER=" + definer + " EVENT " + prefix + "disabled_probe ON SCHEDULE EVERY 1 DAY STARTS '2037-01-01 00:00:00' DISABLE DO INSERT INTO " + prefix + "audit(base_id,actor) VALUES(999,CURRENT_USER());\n")
	query("CALL " + prefix + "add_row(1,'first');CALL " + prefix + "add_row(2,'second');INSERT INTO " + prefix + "child VALUES(1,1);\n")
	got := query("SELECT id,label,bumped FROM " + prefix + "v_nested ORDER BY id;SELECT base_id,actor FROM " + prefix + "audit ORDER BY id;\n")
	if !strings.Contains(got, "1\tfirst\t8") || !strings.Contains(got, "2\tsecond\t9") || strings.Count(got, user+"@localhost") != 2 {
		t.Fatal("actual source dependency or definer behavior absent", got)
	}
	objects := query("SELECT (SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA='" + db.Name + "'),(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='" + db.Name + "'),(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='" + db.Name + "'),(SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='" + db.Name + "');SELECT account_locked FROM mysql.user WHERE User='" + user + "' AND Host='localhost';\n")
	if objects != "2\t2\t1\t1\nY" {
		t.Fatal("full nonzero fixture missing", objects)
	}
	report["source_behavior"] = got
	report["source_object_counts_and_locked_account"] = objects
	b := core.DatabaseBackup{ID: core.ID(), DatabaseID: db.ID, ServerID: server.ID, CreatedAt: core.Now()}
	b, e = runMySQLBackupAt(ctx, base+"/backups", server, db, b, core.MySQLSnapshotReadLock)
	report["backup"] = b
	persist()
	if e != nil {
		t.Fatal(e)
	}
	sql, e := os.ReadFile(filepath.Join(base, "backups", server.ID, b.ID+".sql"))
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"v_base", "v_nested", "bump", "add_row", "after_base", "disabled_probe"} {
		if !strings.Contains(string(sql), "`"+name+"`") {
			t.Fatal("object absent in actual archive", name)
		}
	}
	if !strings.Contains(string(sql), "DEFINER="+definer) {
		t.Fatal("archive silently changed nonroot identity")
	}
	if !positive {
		legacy := b
		legacy.ID = core.ID()
		p := *b.Provenance
		legacy.Provenance = &p
		legacy.Provenance.StoredObjectsJSON = ""
		if e = os.WriteFile(filepath.Join(base, "backups", server.ID, legacy.ID+".sql"), sql, 0600); e != nil {
			t.Fatal(e)
		}
		if e = writeJSON(filepath.Join(base, "backups", server.ID, legacy.ID+".json"), legacy); e != nil {
			t.Fatal(e)
		}
		report["legacy_object_inventory_simulation"] = legacy
		b = legacy
	}
	in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: server, Database: db, Backup: b}
	report["request"] = in
	persist()
	rec, runErr := importMySQLRehearsalAt(ctx, base+"/rehearsals", base+"/backups", in)
	report["rehearsal_phase"] = rec.Phase
	report["error"] = fmt.Sprint(runErr)
	report["unexpected_validation"] = rec.Validation
	persist()
	if rec.StateIdentity != nil {
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if e := stopMySQLRehearsalAt(cleanCtx, base+"/rehearsals", in); e != nil {
				t.Error(e)
				return
			}
			c, e := cleanupMySQLRehearsalAt(cleanCtx, base+"/rehearsals", in, nil)
			report["private_stage_cleanup"] = map[string]any{"phase": c.Phase, "error": fmt.Sprint(e)}
			persist()
			if e != nil {
				t.Error(e)
			}
		}()
	}
	if positive {
		if runErr != nil || rec.Phase != "validated" || rec.Validation == nil {
			t.Fatal("stored object import did not validate", runErr, rec.Phase)
		}
		v := rec.Validation
		if v.Views != 2 || v.Routines != 2 || v.Triggers != 1 || v.Events != 1 || v.Rows != 6 || len(rec.DefinerCopies) != 1 || rec.DefinerCopies[0].User != user {
			t.Fatal("object, row or definer coverage missing", v, rec.DefinerCopies)
		}
		p, _ := planMySQLRehearsal(in)
		dir := filepath.Join(base, "rehearsals", in.AttemptID)
		stage := func(sql string) string {
			t.Helper()
			v, e := mysqlRehearsalQuery(ctx, dir, p, true, sql)
			if e != nil {
				t.Fatal(e)
			}
			return v
		}
		behavior := stage("SELECT id,label,bumped FROM " + prefix + "v_nested ORDER BY id;SELECT base_id,actor FROM " + prefix + "audit ORDER BY id;\n")
		if behavior != got {
			t.Fatal("nested view/function/definer behavior changed", behavior, got)
		}
		definerRows := stage("SELECT DEFINER FROM information_schema.VIEWS WHERE TABLE_SCHEMA='" + db.Name + "' UNION SELECT DEFINER FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='" + db.Name + "' UNION SELECT DEFINER FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='" + db.Name + "' UNION SELECT DEFINER FROM information_schema.EVENTS WHERE EVENT_SCHEMA='" + db.Name + "';\n")
		if definerRows != user+"@localhost" {
			t.Fatal("stored identities rewritten", definerRows)
		}
		locked := stage("SELECT account_locked FROM mysql.user WHERE User='" + user + "' AND Host='localhost';SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA='" + db.Name + "';SELECT @@event_scheduler,@@skip_networking;\n")
		if locked != "Y\nDISABLED\nOFF\t1" {
			t.Fatal("private login, event or network isolation changed", locked)
		}
		quote := mysqlAccountNoBackslash(core.DatabaseBackupDefiner{User: user, Host: "localhost"})
		stage("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';ALTER USER " + quote + " ACCOUNT UNLOCK;\n")
		if _, e = importMySQLRehearsalAt(ctx, base+"/rehearsals", base+"/backups", in); e == nil {
			t.Fatal("unlocked private copy passed validation")
		}
		stage("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';ALTER USER " + quote + " ACCOUNT LOCK;GRANT RELOAD ON *.* TO " + quote + ";\n")
		if _, e = importMySQLRehearsalAt(ctx, base+"/rehearsals", base+"/backups", in); e == nil {
			t.Fatal("global privilege added to copy passed validation")
		}
		stage("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';REVOKE RELOAD ON *.* FROM " + quote + ";\n")
		if _, e = importMySQLRehearsalAt(ctx, base+"/rehearsals", base+"/backups", in); e != nil {
			t.Fatal("unchanged original image not re-observed", e)
		}
		stage("CALL " + prefix + "add_row(3,'private-third');\n")
		future := stage("SELECT id,label,bumped FROM " + prefix + "v_nested WHERE id=3;SELECT base_id,actor FROM " + prefix + "audit WHERE base_id=3;\n")
		if future != "3\tprivate-third\t10\n3\t"+user+"@localhost" {
			t.Fatal("restored procedure/trigger behavior changed", future)
		}
		if _, e = mysqlRehearsalQuery(ctx, dir, p, true, "INSERT INTO "+prefix+"child VALUES(2,99999);\n"); e == nil {
			t.Fatal("foreign key dependency lost")
		}
		if _, e = importMySQLRehearsalAt(ctx, base+"/rehearsals", base+"/backups", in); e == nil {
			t.Fatal("changed private data silently re-imported")
		}
		if stage("SELECT COUNT(*) FROM "+prefix+"base;\n") != "3" {
			t.Fatal("denied replay changed data")
		}
		report["complex_object_restore_supported"] = true
		report["scope"] = "tested source-component same-version schemas and own locked-definer fixture only"
		report["restored_behavior"] = behavior
		report["restored_mutating_behavior"] = future
		report["original_definers_preserved"] = definerRows
		report["isolation"] = locked
		report["account_unlock_and_global_privilege_change_rejected"] = true
		report["foreign_key_violation_rejected"] = true
		report["changed_data_replay_rejected"] = true
		persist()
		return
	}
	if runErr == nil || rec.Phase == "validated" || rec.Validation != nil {
		t.Fatal("missing definer accepted as complete validation")
	}
	p, _ := planMySQLRehearsal(in)
	missing, e := mysqlRehearsalQuery(ctx, filepath.Join(base, "rehearsals", in.AttemptID), p, true, "SELECT COUNT(*) FROM mysql.user WHERE User='"+user+"' AND Host='localhost';\n")
	if e != nil || missing != "0" {
		t.Fatal("negative cause not actual missing definer", missing, e)
	}
	report["actual_missing_definer"] = true
	report["negative_rehearsal_refused_validation"] = true
	persist()
}
