//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func recoveryMariaDBPlanFixture(t *testing.T) (verifiedSystemBundle, recoverySetManifest) {
	t.Helper()
	i := core.MariaDBInstance{ID: strings.Repeat("1", 32), Name: "source_maria", ReleaseID: "mariadb-11.4.13", Port: 13887, MemoryMB: 128, CreatedAt: core.Now()}
	d := mariaDBDatabaseManifest{Database: core.MariaDBDatabase{ID: strings.Repeat("2", 32), InstanceID: i.ID, Name: "original_db", Username: "mdb_" + strings.Repeat("2", 20), CreatedAt: core.Now()}, Password: strings.Repeat("3", 64)}
	v := verifiedSystemBundle{files: map[string][]byte{}}
	for path, value := range map[string]any{"etc/panel/mariadb/" + i.ID + "/instance.json": i, "etc/panel/mariadb/" + i.ID + "/databases/" + d.Database.ID + ".json": d} {
		raw, _ := json.Marshal(value)
		v.files[path] = raw
		v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: path, Mode: 0600, Size: int64(len(raw))})
	}
	b := core.MariaDBBackup{ID: strings.Repeat("4", 32), DatabaseID: d.Database.ID, InstanceID: i.ID, DatabaseName: d.Database.Name, Version: "11.4.13", Bytes: 12, SHA256: strings.Repeat("5", 64), CreatedAt: core.Now()}
	m := recoverySetManifest{Members: []recoverySetMember{{Kind: "mariadb", Path: "backups/mariadb/" + i.ID + "/" + b.ID + ".sql", MariaDB: &b}}}
	return v, m
}

func TestRecoveryMariaDBPlanRetainsIdentityPasswordAndUnknownIntent(t *testing.T) {
	v, m := recoveryMariaDBPlanFixture(t)
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil || len(p.Instances) != 1 || len(p.Databases) != 1 || len(p.Backups) != 1 {
		t.Fatal(p, err)
	}
	if p.Databases[0].Password != strings.Repeat("3", 64) || p.Instances[0].ID != strings.Repeat("1", 32) || p.Databases[0].Database.ID != strings.Repeat("2", 32) || p.Instances[0].Status != "" {
		t.Fatal("source identities or missing-intent evidence changed")
	}
	raw, _ := json.Marshal(recoveryMariaDBJournal{Report: RecoveryMariaDBReport{StartupPolicy: "start-for-component-verification", SourceServiceIntentKnown: false}})
	if strings.Contains(string(raw), strings.Repeat("3", 64)) || strings.Contains(string(raw), "password") {
		t.Fatal("journal leaked credential")
	}
}

func TestRecoveryMariaDBPlanRejectsMismatchedInputs(t *testing.T) {
	for _, kind := range []string{"missing_instance", "instance_id", "instance_version", "database_id", "database_owner", "username", "password", "credential_mode", "active_recovery", "backup_missing", "backup_owner", "backup_version", "backup_name", "backup_path"} {
		t.Run(kind, func(t *testing.T) {
			v, m := recoveryMariaDBPlanFixture(t)
			ip := "etc/panel/mariadb/" + strings.Repeat("1", 32) + "/instance.json"
			dp := "etc/panel/mariadb/" + strings.Repeat("1", 32) + "/databases/" + strings.Repeat("2", 32) + ".json"
			var i core.MariaDBInstance
			json.Unmarshal(v.files[ip], &i)
			var d mariaDBDatabaseManifest
			json.Unmarshal(v.files[dp], &d)
			switch kind {
			case "missing_instance":
				delete(v.files, ip)
			case "instance_id":
				i.ID = strings.Repeat("9", 32)
			case "instance_version":
				i.ReleaseID = "mysql-8.4.11"
			case "database_id":
				d.Database.ID = strings.Repeat("9", 32)
			case "database_owner":
				d.Database.InstanceID = strings.Repeat("9", 32)
			case "username":
				d.Database.Username = "mdb_" + strings.Repeat("9", 20)
			case "password":
				d.Password = "not-an-original-private-password"
			case "credential_mode":
				for n := range v.manifest.Entries {
					if v.manifest.Entries[n].Path == dp {
						v.manifest.Entries[n].Mode = 0644
					}
				}
			case "active_recovery":
				d.Database.RecoveryState = "needs_attention"
			case "backup_missing":
				m.Members = nil
			case "backup_owner":
				m.Members[0].MariaDB.InstanceID = strings.Repeat("9", 32)
			case "backup_version":
				m.Members[0].MariaDB.Version = "11.8.9"
			case "backup_name":
				m.Members[0].MariaDB.DatabaseName = "other_db"
			case "backup_path":
				m.Members[0].Path = "backups/mariadb/foreign.sql"
			}
			if kind != "missing_instance" {
				v.files[ip], _ = json.Marshal(i)
			}
			v.files[dp], _ = json.Marshal(d)
			if _, err := buildRecoveryMariaDBPlan(v, m); err == nil {
				t.Fatal("mismatched MariaDB reconstruction inputs accepted")
			}
		})
	}
}

func TestRecoveryMariaDBActualSnapshotInputsAcceptance(t *testing.T) {
	stage, pass := os.Getenv("PANEL_MARIADB_RECOVERY_STAGE"), os.Getenv("PANEL_MARIADB_RECOVERY_PASS_FILE")
	if os.Geteuid() != 0 || stage == "" || pass == "" {
		t.Skip("explicit authenticated real MariaDB snapshot")
	}
	v, m, _, err := loadRecoveryMySQLInputs(context.Background(), stage, pass)
	if err != nil {
		t.Fatal(err)
	}
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("authenticated set %s: MariaDB instances=%d databases=%d; source service intent not inferred", m.ID, len(p.Instances), len(p.Databases))
}
