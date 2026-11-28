//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Opt-in, one-shot QA only. Never point this test at an original acceptance DB.
func m212LiveFixture(t *testing.T) (mariaDBDatabaseManifest, string) {
	t.Helper()
	path := os.Getenv("PANEL_M212_LIVE_FIXTURE")
	if path == "" {
		t.Skip("requires new one-shot M212 isolated database fixture")
	}
	host, e := os.Hostname()
	if e != nil || host != "lima-panel-fresh-final-debian12" || os.Geteuid() != 0 || path != "/var/lib/panel-m212-qa/live-fixture-create-v3.json" {
		t.Fatal("refusing non-isolated live fixture")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var ledger struct {
		Stage    string `json:"stage"`
		Response struct {
			ID string `json:"id"`
		} `json:"response"`
	}

	if json.Unmarshal(raw, &ledger) != nil || ledger.Stage != "create_returned" {
		t.Fatal("fixture not confirmed")
	}
	m, _, e := findMariaDBDatabase(ledger.Response.ID)
	if e != nil || m.Database.Name != "m212_recovery_probe" || m.Database.InstanceID != "c64dc9798f108235b463370bded6f218" {
		t.Fatal("owned live fixture mismatch", e)
	}
	return m, filepath.Dir(path)
}

func TestMariaDBOverwriteLiveProcessHelper(t *testing.T) {
	if os.Getenv("PANEL_M212_LIVE_HELPER") == "" {
		return
	}
	m, _ := m212LiveFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if backupID := os.Getenv("PANEL_M212_RESTORE_BACKUP"); backupID != "" {
		_, e := restoreMariaDBBackup(ctx, m.Database.ID, backupID, m.Database.Name)
		if e != nil {
			t.Fatal(e)
		}
		t.Fatal("restore helper finished without the planned SIGKILL")
	}
	sql := "CREATE TABLE sentinel(id INT PRIMARY KEY,label VARCHAR(30)); INSERT INTO sentinel VALUES(900,'partial'); SELECT SLEEP(180); INSERT INTO sentinel VALUES(901,'too_late');"
	_, _, e := importMariaDBSQL(ctx, m.Database.ID, m.Database.Name, int64(len(sql)), strings.NewReader(sql))
	if e != nil {
		t.Fatal(e)
	}
	t.Fatal("helper finished without the planned SIGKILL")
}

func TestMariaDBOverwriteLiveRestoreOwned(t *testing.T) {
	m, q := m212LiveFixture(t)
	i, e := readMariaDB(m.Database.InstanceID)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(q, "live-native-v1-state.json"))
	if e != nil {
		t.Fatal(e)
	}
	var prior map[string]any
	if json.Unmarshal(raw, &prior) != nil || prior["stage"] != "passed_import_SIGKILL_only_fixture_retained" || prior["database_id"] != m.Database.ID {
		t.Fatal("original owned import ledger not terminal")
	}
	first, ok := prior["normal_import_safety_backup"].(string)
	if !ok {
		t.Fatal("original owned source missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	ledgerPath := filepath.Join(q, "live-restore-v1-state.json")
	f, e := os.OpenFile(ledgerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal("observe original restore ledger; never replay", e)
	}
	f.Close()
	state := map[string]any{"stage": "started", "database_id": m.Database.ID, "actual_SQL": true, "actual_restore_SIGKILL": false, "original_SQL_replayed": false}
	save := func(stage string) {
		t.Helper()
		state["stage"] = stage
		raw, _ := json.MarshalIndent(state, "", "  ")
		if e := os.WriteFile(ledgerPath, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	query := func(sql string) string {
		t.Helper()
		v, e := mariaDBSQL(ctx, i, sql)
		if e != nil {
			t.Fatal("own restore query failed", e)
		}
		return v
	}
	save("normal_restore_started")
	safety, e := restoreMariaDBBackup(ctx, m.Database.ID, first, m.Database.Name)
	if e != nil {
		t.Fatal(e)
	}
	state["normal_restore_safety_backup"] = safety.ID
	save("normal_restore_returned")
	if query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.sentinel;") != "1:before" || query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.legacy;") != "7:old" || query("CALL `"+m.Database.Name+"`.count_rows();") != "1" || query("SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA='"+m.Database.Name+"' AND EVENT_NAME='disabled_probe';") != "DISABLED" {
		t.Fatal("normal restore object/data verification failed")
	}
	query("INSERT INTO `" + m.Database.Name + "`.sentinel VALUES(2,'trigger_probe');")
	if query("SELECT label FROM `"+m.Database.Name+"`.payload_view WHERE id=2;") != "TRIGGER_PROBE" {
		t.Fatal("restored view/trigger unusable")
	}
	runM212RestoreTail(t, ctx, m, q, state, save)
}

func TestMariaDBOverwriteLiveRestoreContinueOwned(t *testing.T) {
	m, q := m212LiveFixture(t)
	path := filepath.Join(q, "live-restore-v1-state.json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var state map[string]any
	if json.Unmarshal(raw, &state) != nil || state["stage"] != "large_owned_source_started" || state["database_id"] != m.Database.ID {
		t.Fatal("refusing replay or unknown restore state")
	}
	claim, e := os.OpenFile(filepath.Join(q, "restore-continue-v2.claim"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal("continuation already claimed", e)
	}
	claim.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	i, e := readMariaDB(m.Database.InstanceID)
	if e != nil {
		t.Fatal(e)
	}
	count, e := mariaDBSQL(ctx, i, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+m.Database.Name+"' AND TABLE_NAME='large_payload';")
	if e != nil || count != "0" {
		t.Fatal("prior rejected oversized management query changed schema", e)
	}
	save := func(stage string) {
		t.Helper()
		state["stage"] = stage
		raw, _ := json.MarshalIndent(state, "", "  ")
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	state["prior_failure_64KiB_management_limit_preserved"] = true
	runM212RestoreTail(t, ctx, m, q, state, save)
}

func TestMariaDBOverwriteLiveRestoreMarkerContinueOwned(t *testing.T) {
 m,q:=m212LiveFixture(t);path:=filepath.Join(q,"live-restore-v1-state.json")
 raw,e:=os.ReadFile(path);if e!=nil { t.Fatal(e) };var state map[string]any
 if json.Unmarshal(raw,&state)!=nil || state["stage"]!="partial_restore_not_observed_no_SIGKILL_claim" || state["database_id"]!=m.Database.ID || state["actual_restore_SIGKILL"]!=false { t.Fatal("refusing replay or unknown original restore state") }
 claim,e:=os.OpenFile(filepath.Join(q,"restore-marker-continue-v3.claim"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil { t.Fatal("continuation already claimed",e) };claim.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Minute);defer cancel();i,e:=readMariaDB(m.Database.InstanceID);if e!=nil { t.Fatal(e) }
 backupDir,e:=openPrivateBackupDirectory(mariadbBackupsRoot,i.ID);if e!=nil { t.Fatal(e) };journalDir,e:=mariaDBOverwriteDirectoryAt(backupDir,false);backupDir.Close();if e!=nil { t.Fatal(e) }
 j,journalFile,e:=readMariaDBOverwriteAt(journalDir,m.Database.ID);if journalFile!=nil { journalFile.Close() };journalDir.Close()
 if e!=nil || j.Phase!="completed" || j.Source.ID!=state["large_source_backup"] { t.Fatal("previous restore is not a terminal data decision",e) }
 count,e:=mariaDBSQL(ctx,i,"SELECT COUNT(*) FROM `"+m.Database.Name+"`.large_payload;");if e!=nil || count!="40000" { t.Fatal("previous uninterrupted source not confirmed",e) }
 count,e=mariaDBSQL(ctx,i,"SELECT COUNT(*) FROM `"+m.Database.Name+"`.sentinel WHERE id=42;");if e!=nil || count!="0" { t.Fatal("previous data differs from its completed source",e) }
 state["previous_uninterrupted_large_source_backup"]=j.Source.ID;state["previous_uninterrupted_restore_safety_backup"]=j.Safety.ID
 save:=func(stage string){t.Helper();state["stage"]=stage;raw,_:=json.MarshalIndent(state,"","  ");if e:=os.WriteFile(path,raw,0600);e!=nil { t.Fatal(e) }}
 save("marker_continuation_drop_own_large_table_started")
 if _,e=mariaDBSQL(ctx,i,"DROP TABLE `"+m.Database.Name+"`.large_payload;");e!=nil { t.Fatal(e) }
 state["prior_unobserved_restore_failure_preserved"]=true
 runM212RestoreTail(t,ctx,m,q,state,save)
}

func runM212RestoreTail(t *testing.T, ctx context.Context, m mariaDBDatabaseManifest, q string, state map[string]any, save func(string)) {
	t.Helper()
	i, e := readMariaDB(m.Database.InstanceID)
	if e != nil {
		t.Fatal(e)
	}
	query := func(sql string) string {
		t.Helper()
		v, e := mariaDBSQL(ctx, i, sql)
		if e != nil {
			t.Fatal("own restore query failed", e)
		}
		return v
	}
	save("large_owned_source_started")
	query("USE `" + m.Database.Name + "`; CREATE TABLE a_restore_marker(id INT PRIMARY KEY,label VARCHAR(30)); INSERT INTO a_restore_marker VALUES(212,'source_marker'); CREATE TABLE large_payload(id INT PRIMARY KEY,payload VARCHAR(256)); INSERT INTO large_payload VALUES(1,REPEAT('x',256));")
	for offset := 1; offset < 40000; offset *= 2 {
		query("INSERT INTO `" + m.Database.Name + "`.large_payload SELECT id+" + strconv.Itoa(offset) + ",payload FROM `" + m.Database.Name + "`.large_payload;")
	}
	query("DELETE FROM `" + m.Database.Name + "`.large_payload WHERE id>40000;")

	source, e := createMariaDBBackup(ctx, m.Database.ID, "")
	if e != nil {
		t.Fatal(e)
	}
	state["large_source_backup"] = source.ID
	state["large_source_bytes"] = source.Bytes
	save("large_owned_source_returned")
	query("USE `" + m.Database.Name + "`; DROP TABLE a_restore_marker,large_payload; UPDATE sentinel SET label='before_restore' WHERE id=1; INSERT INTO sentinel VALUES(42,'kept');")
	save("own_before_restore_committed")
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestMariaDBOverwriteLiveProcessHelper$", "-test.timeout=5m")
	child.Env = append(os.Environ(), "PANEL_M212_LIVE_HELPER=restore", "PANEL_M212_RESTORE_BACKUP="+source.ID)
	log, e := os.OpenFile(filepath.Join(q, "live-restore-marker-child.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	child.Stdout, child.Stderr = log, log
	save("restore_SIGKILL_child_starting")
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = child.Process.Kill() }()
	state["child_pid"] = child.Process.Pid
	save("restore_SIGKILL_child_started")
	partial := false
	deadline := time.Now().Add(150 * time.Second)
	for time.Now().Before(deadline) {
		dir, e := openPrivateBackupDirectory(mariadbBackupsRoot, i.ID)
		if e != nil {
			t.Fatal(e)
		}
		journals, e := mariaDBOverwriteDirectoryAt(dir, false)
		dir.Close()
		if e == nil {
			j, f, er := readMariaDBOverwriteAt(journals, m.Database.ID)
			if f != nil {
				f.Close()
			}
			journals.Close()
			if er == nil && j.Phase == "importing" && j.Action == "restore" && j.Source.ID == source.ID {
                marker,markerErr:=mariaDBSQL(ctx,i,"SELECT label FROM `"+m.Database.Name+"`.a_restore_marker WHERE id=212;")
                active,activeErr:=mariaDBSQL(ctx,i,"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID="+strconv.FormatUint(j.RootConnection,10)+" AND USER='root' AND INFO LIKE 'INSERT INTO `large_payload`%';")
                if markerErr==nil && marker=="source_marker" && activeErr==nil && active=="1" { partial=true;state["restored_marker_before_SIGKILL"]=marker;state["active_root_restore_connection_before_SIGKILL"]=j.RootConnection;break }

			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !partial {
		save("partial_restore_not_observed_no_SIGKILL_claim")
		t.Fatal("did not observe partially restored rows")
	}
	save("partial_restore_observed_before_SIGKILL")
	if e = child.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = child.Wait(); e == nil {
		t.Fatal("restore helper did not die")
	}
	state["actual_restore_SIGKILL"] = true
	save("actual_restore_helper_killed")
	dir, unlock, e := lockMariaDBBackupOperations(ctx, i.ID)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	journalDir, e := mariaDBOverwriteDirectoryAt(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	defer journalDir.Close()
	j, journalFile, e := readMariaDBOverwriteAt(journalDir, m.Database.ID)
	if journalFile != nil {
		journalFile.Close()
	}
	if e != nil || j.Phase != "importing" {
		t.Fatal("crashed restore journal missing", e)
	}
	state["crashed_operation_id"], state["crashed_safety_backup"] = j.ID, j.Safety.ID
	save("independent_restore_recovery_started")
	if e = recoverMariaDBOverwriteAt(ctx, journalDir, &j, m); e != nil {
		t.Fatal(e)
	}
	if j.Phase != "rolled_back" || query("SELECT GROUP_CONCAT(CONCAT(id,':',label) ORDER BY id SEPARATOR ',') FROM `"+m.Database.Name+"`.sentinel;") != "1:before_restore,2:TRIGGER_PROBE,42:KEPT" || query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+m.Database.Name+"' AND TABLE_NAME IN ('large_payload','a_restore_marker');") != "0" {
		t.Fatal("operation-before data not recovered")
	}
	client, e := newMariaDBImportClient(i, m)
	if e != nil {
		t.Fatal(e)
	}
	defer client.file.Close()
	if e = client.run(ctx, strings.NewReader("SELECT 1;")); e != nil {
		t.Fatal("restored credentials unusable", e)
	}
	query("INSERT INTO `" + m.Database.Name + "`.sentinel VALUES(888,'after_restore');")
	if e = recoverMariaDBOverwriteAt(ctx, journalDir, &j, m); e != nil {
		t.Fatal(e)
	}
	if query("SELECT label FROM `"+m.Database.Name+"`.sentinel WHERE id=888;") != "AFTER_RESTORE" {
		t.Fatal("terminal retry erased new writes")
	}
	state["objects_MyISAM_routine_view_trigger_disabled_event_preserved"] = true
	state["new_application_writes_preserved_on_terminal_retry"] = true
	state["full_P0_passed"] = false
	save("passed_restore_SIGKILL_fixture_retained")
}

func TestMariaDBOverwriteLiveOwned(t *testing.T) {
	m, q := m212LiveFixture(t)
	i, e := readMariaDB(m.Database.InstanceID)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	ledgerPath := filepath.Join(q, "live-native-v1-state.json")
	file, e := os.OpenFile(ledgerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal("observe existing live ledger; never replay", e)
	}
	file.Close()
	state := map[string]any{"stage": "started", "database_id": m.Database.ID, "actual_SQL": true, "actual_SQL_SIGKILL": false, "original_SQL_replayed": false}
	save := func(stage string) {
		t.Helper()
		state["stage"] = stage
		raw, _ := json.MarshalIndent(state, "", "  ")
		if e := os.WriteFile(ledgerPath, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	query := func(sql string) string {
		t.Helper()
		out, e := mariaDBSQL(ctx, i, sql)
		if e != nil {
			t.Fatal("own SQL failed", e)
		}
		return out
	}
	save("own_seed_started")
	query("USE `" + m.Database.Name + "`; CREATE TABLE sentinel(id INT PRIMARY KEY,label VARCHAR(30)); INSERT INTO sentinel VALUES(1,'before'); CREATE TABLE legacy(id INT PRIMARY KEY,label VARCHAR(30)) ENGINE=MyISAM; INSERT INTO legacy VALUES(7,'old'); CREATE VIEW payload_view AS SELECT id,label FROM sentinel; CREATE PROCEDURE count_rows() SELECT COUNT(*) FROM sentinel; CREATE TRIGGER labelled BEFORE INSERT ON sentinel FOR EACH ROW SET NEW.label=UPPER(NEW.label); CREATE EVENT disabled_probe ON SCHEDULE EVERY 1 DAY DISABLE DO INSERT INTO sentinel VALUES(99,'event');")
	save("own_seed_returned")
	importSQL := func(tag, sql string, wantSuccess bool) {
		t.Helper()
		save(tag + "_started")
		b, _, err := importMariaDBSQL(ctx, m.Database.ID, m.Database.Name, int64(len(sql)), strings.NewReader(sql))
		if (err == nil) != wantSuccess {
			state["failure_case"] = tag
			save(tag + "_unexpected_result")
			t.Fatal(tag, "success differs", err)
		}
		state[tag+"_safety_backup"] = b.ID
		save(tag + "_returned")
	}
	importSQL("normal_import", "CREATE TABLE sentinel(id INT PRIMARY KEY,label VARCHAR(30)); INSERT INTO sentinel VALUES(100,'normal'); CREATE PROCEDURE count_rows() SELECT COUNT(*) FROM sentinel;", true)
	if query("CALL `"+m.Database.Name+"`.count_rows();") != "1" {
		t.Fatal("default-definer routine unusable")
	}
	importSQL("account_unlock_denied", "ALTER USER CURRENT_USER() ACCOUNT UNLOCK;", false)
	if query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.sentinel;") != "100:normal" {
		t.Fatal("account-unlock failure did not restore")
	}
	importSQL("event_creation_denied", "CREATE EVENT forbidden_event ON SCHEDULE EVERY 1 SECOND DO SELECT 1;", false)
	if query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.sentinel;") != "100:normal" {
		t.Fatal("event failure did not restore")
	}
	importSQL("self_password_restored", "CREATE TABLE sentinel(id INT PRIMARY KEY,label VARCHAR(30)); INSERT INTO sentinel VALUES(100,'normal'); SET PASSWORD=PASSWORD('m212-known-but-locked');", true)
	client, e := newMariaDBImportClient(i, m)
	if e != nil {
		t.Fatal(e)
	}
	defer client.file.Close()
	if e = client.run(ctx, strings.NewReader("SELECT 1;")); e != nil {
		t.Fatal("original password not restored", e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestMariaDBOverwriteLiveProcessHelper$", "-test.timeout=4m")
	child.Env = append(os.Environ(), "PANEL_M212_LIVE_HELPER=import")
	log, e := os.OpenFile(filepath.Join(q, "live-import-child.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	child.Stdout, child.Stderr = log, log
	save("SQL_SIGKILL_child_starting")
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	state["child_pid"] = child.Process.Pid
	save("SQL_SIGKILL_child_started")
	defer func() { _ = child.Process.Kill() }()
	var observed mariaDBOverwriteJournal
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		dir, e := openPrivateBackupDirectory(mariadbBackupsRoot, i.ID)
		if e != nil {
			t.Fatal(e)
		}
		journals, e := mariaDBOverwriteDirectoryAt(dir, false)
		dir.Close()
		if e == nil {
			observed, f, er := readMariaDBOverwriteAt(journals, m.Database.ID)
			if f != nil {
				f.Close()
			}
			journals.Close()
			if er == nil && observed.Phase == "importing" {
				value, er := mariaDBSQL(ctx, i, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='"+m.Database.Username+"' AND INFO='SELECT SLEEP(180)';")
				if er == nil && value == "1" {
					break
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The partial row is visible in the real server before killing the helper.
	if query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.sentinel;") != "900:partial" {
		t.Fatal("did not observe actual partial SQL")
	}
	if query("SELECT COUNT(*) FROM mysql.global_priv WHERE User='"+m.Database.Username+"' AND COALESCE(JSON_VALUE(Priv,'$.account_locked'),0)=1;") != "2" {
		t.Fatal("new application writes not isolated")
	}
	if e = client.run(ctx, strings.NewReader("SELECT 1;")); e == nil {
		t.Fatal("locked application could connect")
	}
	save("partial_SQL_observed_before_SIGKILL")
	if e = child.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = child.Wait(); e == nil {
		t.Fatal("helper did not die")
	}
	state["actual_SQL_SIGKILL"] = true
	save("actual_SQL_helper_killed")
	dir, unlock, e := lockMariaDBBackupOperations(ctx, i.ID)
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	journals, e := mariaDBOverwriteDirectoryAt(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	defer journals.Close()
	observed, f, e := readMariaDBOverwriteAt(journals, m.Database.ID)
	if f != nil {
		f.Close()
	}
	if e != nil || observed.Phase != "importing" {
		t.Fatal("durable import decision missing", e)
	}
	state["crashed_operation_id"], state["crashed_safety_backup"] = observed.ID, observed.Safety.ID
	save("independent_recovery_started")
	if e = recoverMariaDBOverwriteAt(ctx, journals, &observed, m); e != nil {
		t.Fatal(e)
	}
	if observed.Phase != "rolled_back" || query("SELECT CONCAT(id,':',label) FROM `"+m.Database.Name+"`.sentinel;") != "100:normal" {
		t.Fatal("actual rollback data mismatch")
	}
	if e = client.run(ctx, strings.NewReader("SELECT 1;")); e != nil {
		t.Fatal("original credentials not recovered", e)
	}
	query("INSERT INTO `" + m.Database.Name + "`.sentinel VALUES(777,'after_recovery');")
	if e = recoverMariaDBOverwriteAt(ctx, journals, &observed, m); e != nil {
		t.Fatal(e)
	}
	if query("SELECT COUNT(*) FROM `"+m.Database.Name+"`.sentinel WHERE id=777 AND label='after_recovery';") != "1" {
		t.Fatal("terminal recovery overwrote new writes")
	}
	state["new_application_writes_preserved_on_terminal_retry"] = true
	state["full_P0_passed"] = false
	state["restore_SIGKILL_passed"] = false
	save("passed_import_SIGKILL_only_fixture_retained")
}
