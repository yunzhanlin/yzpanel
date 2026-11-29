//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func legacyRehearsalTestRequest() mysqlRehearsalRequest {
	in := rehearsalTestRequest()
	in.Backup.Provenance = nil
	in.Legacy = &mysqlRehearsalLegacyConditions{Format: 1, Basis: mysqlLegacyBasis, ServerID: in.Server.ID, DatabaseID: in.Database.ID, DatabaseName: in.Database.Name, BackupID: in.Backup.ID, BackupSHA256: in.Backup.SHA256, ObservedAt: core.Now(), Version: in.Backup.Version, CharacterSet: "utf8mb4", Collation: "utf8mb4_0900_ai_ci", SQLMode: "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION", AccountNames: []core.DatabaseBackupDefiner{{User: "old_definer", Host: "localhost"}, {User: "root", Host: "localhost"}}}
	return in
}

func TestMySQLRehearsalLegacyConditionsAreExplicitAndBound(t *testing.T) {
	in := legacyRehearsalTestRequest()
	if e := mysqlRehearsalContract(in); e != nil {
		t.Fatal(e)
	}
	version, charset, collation, _, tables, nonTxn := mySQLRehearsalSchemaConditions(in)
	if version != in.Backup.Version || charset != "utf8mb4" || collation != "utf8mb4_0900_ai_ci" || tables != -1 || nonTxn != -1 || in.Backup.Provenance != nil {
		t.Fatal("current conditions invented historical values")
	}
	objects, accounts, e := mySQLRehearsalDefinerInventory(in)
	if e != nil || objects != nil || len(accounts) != 2 {
		t.Fatal("current account names became historical object counts", e)
	}
	for name, mutate := range map[string]func(*mysqlRehearsalRequest){
		"confirmation_missing": func(v *mysqlRehearsalRequest) { v.Legacy = nil },
		"basis":                func(v *mysqlRehearsalRequest) { v.Legacy.Basis = "backup_history" },
		"instance":             func(v *mysqlRehearsalRequest) { v.Legacy.ServerID = core.ID() },
		"database":             func(v *mysqlRehearsalRequest) { v.Legacy.DatabaseID = core.ID() },
		"name":                 func(v *mysqlRehearsalRequest) { v.Legacy.DatabaseName = "other" },
		"backup":               func(v *mysqlRehearsalRequest) { v.Legacy.BackupID = core.ID() },
		"digest":               func(v *mysqlRehearsalRequest) { v.Legacy.BackupSHA256 = strings.Repeat("d", 64) },
		"version":              func(v *mysqlRehearsalRequest) { v.Legacy.Version = "8.4.11" },
		"time":                 func(v *mysqlRehearsalRequest) { v.Legacy.ObservedAt = "yesterday" },
		"charset_sql":          func(v *mysqlRehearsalRequest) { v.Legacy.CharacterSet = "utf8mb4;DROP" },
		"collation_sql":        func(v *mysqlRehearsalRequest) { v.Legacy.Collation = "utf8mb4'" },
		"mode_sql":             func(v *mysqlRehearsalRequest) { v.Legacy.SQLMode = "STRICT_TRANS_TABLES';" },
		"nil_accounts":         func(v *mysqlRehearsalRequest) { v.Legacy.AccountNames = nil },
		"duplicate":            func(v *mysqlRehearsalRequest) { v.Legacy.AccountNames[1] = v.Legacy.AccountNames[0] },
		"unsorted": func(v *mysqlRehearsalRequest) {
			v.Legacy.AccountNames[0], v.Legacy.AccountNames[1] = v.Legacy.AccountNames[1], v.Legacy.AccountNames[0]
		},
		"control": func(v *mysqlRehearsalRequest) { v.Legacy.AccountNames[0].User = "a\n" },
		"known_source_override": func(v *mysqlRehearsalRequest) {
			v.Backup.Provenance = rehearsalTestRequest().Backup.Provenance
			v.Backup.Provenance.StoredObjectsJSON, _ = core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1})
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(in)
			var changed mysqlRehearsalRequest
			if json.Unmarshal(raw, &changed) != nil {
				t.Fatal("fixture")
			}
			mutate(&changed)
			if e := mysqlRehearsalContract(changed); e == nil {
				t.Fatal("changed binding accepted")
			}
		})
	}
	// A known historical schema stays authoritative even when only account
	// names require the explicit current-target fallback.
	in.Backup.Provenance = rehearsalTestRequest().Backup.Provenance
	if e = mysqlRehearsalContract(in); e != nil {
		t.Fatal(e)
	}
	_, charset, _, _, tables, _ = mySQLRehearsalSchemaConditions(in)
	if charset != "latin1" || tables != 0 {
		t.Fatal("current conditions replaced known source schema")
	}
}

func TestMySQLRestoreRehearsalPlanRetainsOriginalAttempt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux archive and plan required")
	}
	root := privateFixtureDir(t)
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	in := rehearsalTestRequest()
	in.Backup.Provenance.StoredObjectsJSON, _ = core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1})
	sql := []byte("CREATE TABLE known_archive(id INT);\n")
	in.Backup.Bytes, in.Backup.SHA256, in.Backup.CreatedAt = int64(len(sql)), core.Hash(string(sql)), core.Now()
	backups := filepath.Join(root, "backups")
	archiveDir := filepath.Join(backups, in.Server.ID)
	if e := os.MkdirAll(archiveDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := writeJSON(filepath.Join(archiveDir, in.Backup.ID+".json"), in.Backup); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(archiveDir, in.Backup.ID+".sql"), sql, 0600); e != nil {
		t.Fatal(e)
	}
	op := core.DatabaseOperation{Action: "restore_database", JobID: in.JobID, Server: in.Server, Database: in.Database, Backup: in.Backup}
	base := filepath.Join(root, "plans")
	first, e := prepareRestoreRehearsalPlanAt(t.Context(), base, backups, op, false)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(base, op.JobID+".json")
	before, _ := os.ReadFile(path)
	// Observation does not touch the archive or refresh target conditions. A
	// missing archive is still rejected by the eventual rehearsal import.
	if e = os.Rename(backups, backups+".held"); e != nil {
		t.Fatal(e)
	}
	again, e := prepareRestoreRehearsalPlanAt(t.Context(), base, backups, op, false)
	if e != nil || first.Request.AttemptID != again.Request.AttemptID || first.Binding != again.Binding {
		t.Fatal("original attempt replaced", e)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("observation rewrote plan")
	}
	for name, mutate := range map[string]func(*core.DatabaseOperation){
		"backup":          func(v *core.DatabaseOperation) { v.Backup.SHA256 = strings.Repeat("c", 64) },
		"target_revision": func(v *core.DatabaseOperation) { v.Database.Revision++ },
		"target_instance": func(v *core.DatabaseOperation) { v.Server.Port++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := op
			mutate(&changed)
			if _, e := prepareRestoreRehearsalPlanAt(t.Context(), base, backups, changed, false); e == nil {
				t.Fatal("original plan reused for changed operation")
			}
		})
	}
	if _, e = prepareRestoreRehearsalPlanAt(t.Context(), base, backups, op, true); e == nil {
		t.Fatal("changed confirmation accepted")
	}
	if e = os.WriteFile(path, append(before[:len(before)-2], []byte(",\"unknown\":true}\n")...), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readRestoreRehearsalPlanAt(base, op.JobID); e == nil {
		t.Fatal("unknown field admitted")
	}
	if e = os.WriteFile(path, before, 0600); e != nil {
		t.Fatal(e)
	}
	first.Request.AttemptID = core.ID()
	if validRestoreRehearsalPlan(first) {
		t.Fatal("plan attempt changed without binding rejection")
	}
}
