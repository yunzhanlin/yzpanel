//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"testing"
)

func restoreGuardFixture(t *testing.T) (string, mysqlOverwriteJournal) {
	return restoreGuardFixtureWithRuntime(t, nil)
}

func restoreGuardFixtureWithRuntime(t *testing.T, rt *core.DatabaseRestoreRuntime) (string, mysqlOverwriteJournal) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux recovery guard required")
	}
	base := privateFixtureDir(t)
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	in := rehearsalTestRequest()
	in.Backup.Provenance.StoredObjectsJSON, _ = core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1})
	old := in.Database
	old.Status = "ready"
	old.Revision = 1
	old.CreatedAt = core.Now()
	old.Username = "db_" + old.ID[:20]
	db := old
	db.Revision++
	db.LastJobID = in.JobID
	op := core.DatabaseOperation{JobID: in.JobID, Action: "restore_database", Server: in.Server, Database: db, PreviousDatabase: &old, Backup: in.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
	op.RestoreRuntime = rt
	if rt != nil {
		op.Restore.Format = 2
		op.Restore.DisconnectInstanceClients, op.Restore.LockInstanceAccounts = true, true
	}
	in.Database = db
	p := mysqlRestoreRehearsalPlan{Format: 1, Operation: op, Request: in, CreatedAt: core.Now()}
	p.Binding = restoreRehearsalPlanBinding(p)
	j := mysqlOverwriteJournal{Operation: op, Phase: "prepared", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", Grants: map[string][]string{"localhost": accountPrivileges("manager"), "127.0.0.1": accountPrivileges("manager")}, UpdatedAt: core.Now(), Restore: &mysqlRestoreCutover{Plan: p, OriginalEventState: "ON"}}
	if !validDatabaseRestoreOperation(op) || !validOverwriteJournal(j) {
		t.Fatal("fixture contract invalid")
	}
	if e := saveOverwriteJournal(base, j); e != nil {
		t.Fatal(e)
	}
	return base, j
}
func TestDatabaseRestoreGuardKeepsOriginalPlanEventsAndImage(t *testing.T) {
	base, j := restoreGuardFixture(t)
	clone := func() mysqlOverwriteJournal {
		raw, _ := json.Marshal(j)
		var v mysqlOverwriteJournal
		if json.Unmarshal(raw, &v) != nil {
			t.Fatal("fixture")
		}
		return v
	}
	for _, what := range []string{"events", "attempt", "confirmation", "target"} {
		t.Run(what, func(t *testing.T) {
			v := clone()
			switch what {
			case "events":
				v.Restore.OriginalEventState = "OFF"
			case "attempt":
				v.Restore.Plan.Request.AttemptID = core.ID()
				v.Restore.Plan.Binding = restoreRehearsalPlanBinding(v.Restore.Plan)
			case "confirmation":
				v.Operation.Restore.PauseInstanceEvents = false
			case "target":
				v.Operation.Database.Revision++
			}
			if e := saveOverwriteJournal(base, v); e == nil {
				t.Fatal("original guard identity overwritten")
			}
		})
	}
	if e := transitionOverwrite(base, &j, "secured"); e != nil {
		t.Fatal(e)
	}
	j.Before = mysqlFingerprint{Sum: core.Hash("before"), Rows: 0}
	j.Backup = core.DatabaseBackup{ID: j.Operation.JobID, ServerID: j.Operation.Server.ID, DatabaseID: j.Operation.Database.ID, Version: "8.0.46", Bytes: 42, SHA256: core.Hash("before archive")}
	if e := transitionOverwrite(base, &j, "backup_ready"); e != nil {
		t.Fatal(e)
	}
	if e := transitionOverwrite(base, &j, "importing"); e == nil {
		t.Fatal("private validation bypassed")
	}
	j.Restore.Validation = &mysqlRehearsalValidation{Version: "8.0.46", Database: j.Operation.Database.Name, CharacterSet: "latin1", Collation: "latin1_swedish_ci", RowSum: core.Hash("private rows"), DefinitionSHA256: core.Hash("private DDL")}
	if e := saveOverwriteJournal(base, j); e != nil {
		t.Fatal(e)
	}
	changed := clone()
	changed.Restore.Validation.RowSum = core.Hash("changed private image")
	if e := saveOverwriteJournal(base, changed); e == nil {
		t.Fatal("original private image replaced")
	}
	if e := transitionOverwrite(base, &j, "importing"); e != nil {
		t.Fatal(e)
	}
	j.Imported = mysqlFingerprint{Sum: core.Hash("actual target"), Rows: 0}
	for _, phase := range []string{"imported", "completed"} {
		if e := transitionOverwrite(base, &j, phase); e != nil {
			t.Fatal(e)
		}
	}
	if e := transitionOverwrite(base, &j, "rolling_back"); e == nil {
		t.Fatal("published data can be rolled back over new writes")
	}
	read, e := readOverwriteJournal(base, j.Operation.JobID)
	if e != nil || read.Restore.OriginalEventState != "ON" || read.Restore.Plan.Request.AttemptID != j.Restore.Plan.Request.AttemptID {
		t.Fatal("original guard lost", e)
	}
}

func TestDatabaseRestoreDispatchCannotAssumeMissingProcess(t *testing.T) {
	ok := map[string]string{"LoadState": "loaded", "ActiveState": "inactive", "MainPID": "0", "ControlPID": "0", "Job": "0"}
	if !stoppedRestoreDispatch(ok) {
		t.Fatal("known stopped original refused")
	}
	for _, field := range []string{"MainPID", "ControlPID", "Job", "ActiveState", "LoadState"} {
		changed := map[string]string{}
		for k, v := range ok {
			changed[k] = v
		}
		changed[field] = "unknown"
		if stoppedRestoreDispatch(changed) {
			t.Fatal("unknown/live original treated as stopped", field)
		}
	}
	unit := "panel-mysql-job@" + core.ID() + ".service"
	paths, e := databaseRestoreDispatchCgroupPaths(unit, map[string]string{"Slice": "system-panel\\x2dmysql\\x2djob.slice"})
	if e != nil || len(paths) != 2 || paths[1] != "system.slice/system-panel\\x2dmysql\\x2djob.slice/"+unit {
		t.Fatal("template slice not checked", paths, e)
	}
	for _, props := range []map[string]string{{"Slice": "another.slice"}, {"Slice": "system.slice", "ControlGroup": "/system.slice/foreign.service"}} {
		if _, e := databaseRestoreDispatchCgroupPaths(unit, props); e == nil {
			t.Fatal("unknown control group accepted")
		}
	}
}

func TestDatabaseRestoreGuardRetainsRuntimeAfterWorkerFailure(t *testing.T) {
	base, j := restoreGuardFixture(t)
	refs, e := mysqlReplacementReferencesAt(base, j.Operation.Server.ReleaseID)
	if e != nil || len(refs) != 1 || refs[0].ID != j.Operation.JobID || refs[0].State != "prepared" {
		t.Fatal("durable guard lost its runtime binding", refs, e)
	}
	if refs, e = mysqlReplacementReferencesAt(base, "mysql-8.4.11"); e != nil || len(refs) != 0 {
		t.Fatal("guard bound another runtime", refs, e)
	}
	for _, phase := range []string{"aborting", "restored", "rolled_back"} {
		if e = transitionOverwrite(base, &j, phase); e != nil {
			t.Fatal(e)
		}
	}
	if refs, e = mysqlReplacementReferencesAt(base, ""); e != nil || len(refs) != 0 {
		t.Fatal("final data decision kept an active guard reference", refs, e)
	}
	if e = os.WriteFile(base+"/"+j.Operation.JobID+".json", []byte(`{"operation":null}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = mysqlReplacementReferencesAt(base, ""); e == nil {
		t.Fatal("damaged guard treated as no references")
	}
}

func TestDatabaseRestoreBackupRetentionLockKeepsActiveReaders(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-private Linux backup use lock required")
	}
	base := privateFixtureDir(t)
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := lockMySQLBackupUseAt(base, false)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := lockMySQLBackupUseAt(base, false)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if f, e := lockMySQLBackupUseAt(base, true); e == nil {
		f.Close()
		t.Fatal("retention acquired exclusive use during restore")
	}
	a.Close()
	if f, e := lockMySQLBackupUseAt(base, true); e == nil {
		f.Close()
		t.Fatal("another active restore reader lost protection")
	}
	b.Close()
	ex, e := lockMySQLBackupUseAt(base, true)
	if e != nil {
		t.Fatal(e)
	}
	defer ex.Close()
	if f, e := lockMySQLBackupUseAt(base, false); e == nil {
		f.Close()
		t.Fatal("restore entered while deletion owns lock")
	}
}
