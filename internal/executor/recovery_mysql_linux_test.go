//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func recoveryMySQLPlanFixture(t *testing.T) (verifiedSystemBundle, recoverySetManifest, func(string, ...any)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE mysql_servers(id TEXT,name TEXT,release_id TEXT,port INTEGER,status TEXT,created_at TEXT);
CREATE TABLE mysql_databases(id TEXT,server_id TEXT,name TEXT,username TEXT,status TEXT,created_at TEXT);
CREATE TABLE mysql_database_lifecycle(database_id TEXT,revision INTEGER,last_job_id TEXT);
CREATE TABLE mysql_accounts(id TEXT,server_id TEXT,name TEXT,username TEXT,role TEXT,database_ids TEXT,enabled INTEGER,status TEXT,revision INTEGER,created_at TEXT,updated_at TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	s := core.DatabaseServer{ID: strings.Repeat("1", 32), Name: "source", ReleaseID: "mysql-8.4.11", Port: 13306, Status: "running", CreatedAt: core.Now()}
	d := core.Database{ID: strings.Repeat("2", 32), ServerID: s.ID, Name: "source_db", Username: "db_" + strings.Repeat("2", 20), Status: "quarantined", CreatedAt: core.Now(), Revision: 3, LastJobID: strings.Repeat("3", 32)}
	a := core.DatabaseAccount{ID: strings.Repeat("4", 32), ServerID: s.ID, Name: "original_readonly", Username: "app_" + strings.Repeat("4", 20), Role: "readonly", DatabaseIDs: []string{d.ID}, Enabled: false, Status: "quarantined", Revision: 2, CreatedAt: core.Now(), UpdatedAt: core.Now()}
	ids, _ := json.Marshal(a.DatabaseIDs)
	for _, query := range []struct {
		q    string
		args []any
	}{
		{"INSERT INTO mysql_servers VALUES(?,?,?,?,?,?)", []any{s.ID, s.Name, s.ReleaseID, s.Port, s.Status, s.CreatedAt}},
		{"INSERT INTO mysql_databases VALUES(?,?,?,?,?,?)", []any{d.ID, d.ServerID, d.Name, d.Username, d.Status, d.CreatedAt}},
		{"INSERT INTO mysql_database_lifecycle VALUES(?,?,?)", []any{d.ID, d.Revision, d.LastJobID}},
		{"INSERT INTO mysql_accounts VALUES(?,?,?,?,?,?,?,?,?,?,?)", []any{a.ID, a.ServerID, a.Name, a.Username, a.Role, string(ids), a.Enabled, a.Status, a.Revision, a.CreatedAt, a.UpdatedAt}},
	} {
		if _, err = db.Exec(query.q, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v := verifiedSystemBundle{manifest: systemBackupManifest{Schema: 53, Arch: runtime.GOARCH}, digest: strings.Repeat("a", 64), files: map[string][]byte{"var/lib/panel/panel.db": raw}}
	add := func(name string, value any) {
		b, _ := json.Marshal(value)
		v.files[name] = b
		v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: name, Mode: 0600, Size: int64(len(b))})
	}
	add("etc/panel/mysql/"+s.ID+"/instance.json", mysqlManifest{Server: s, Ready: true})
	add("etc/panel/mysql/"+s.ID+"/root.json", mysqlCredential{Username: "root", Password: strings.Repeat("b", 64)})
	add("etc/panel/mysql/"+s.ID+"/databases/"+d.ID+".json", d)
	add("etc/panel/mysql/"+s.ID+"/databases/"+d.ID+".credential.json", mysqlCredential{Username: d.Username, Password: strings.Repeat("c", 64)})
	ref := "pending-" + strings.Repeat("5", 32) + ".json"
	add("etc/panel/mysql/"+s.ID+"/accounts/"+a.ID+"/manifest.json", mysqlAccountManifest{Account: a, LastJobID: strings.Repeat("6", 32), CredentialRef: ref})
	add("etc/panel/mysql/"+s.ID+"/accounts/"+a.ID+"/"+ref, mysqlCredential{Username: a.Username, Password: strings.Repeat("d", 64)})
	b := core.DatabaseBackup{ID: strings.Repeat("7", 32), DatabaseID: d.ID, ServerID: s.ID, Version: "8.4.11", Bytes: 12, SHA256: strings.Repeat("e", 64), CreatedAt: core.Now()}
	m := recoverySetManifest{Snapshot: core.SystemBackup{SHA256: v.digest}, Members: []recoverySetMember{{Kind: "database", Path: "backups/mysql/" + s.ID + "/" + b.ID + ".sql", MySQL: &b}}}
	mutate := func(q string, args ...any) {
		db, e := sql.Open("sqlite", path)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
		db.Close()
		v.files["var/lib/panel/panel.db"], e = os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
	}
	return v, m, mutate
}

func TestRecoveryMySQLPlanRetainsIdentityCredentialsAndQuarantine(t *testing.T) {
	v, m, _ := recoveryMySQLPlanFixture(t)
	p, err := buildRecoveryMySQLPlan(context.Background(), v, m)
	if err != nil || len(p.Servers) != 1 || len(p.Databases) != 1 || len(p.Accounts) != 1 {
		t.Fatal(p, err)
	}
	if p.Databases[0].Status != "quarantined" || p.Databases[0].Revision != 3 || p.Accounts[0].Enabled || p.Accounts[0].Role != "readonly" || p.Accounts[0].Status != "quarantined" {
		t.Fatal("source access intent lost")
	}
	if p.Credentials["server/"+p.Servers[0].ID].Password != strings.Repeat("b", 64) || p.Credentials["database/"+p.Databases[0].ID].Password != strings.Repeat("c", 64) || p.Credentials["account/"+p.Accounts[0].ID].Password != strings.Repeat("d", 64) {
		t.Fatal("original credentials replaced")
	}
	encoded, _ := json.Marshal(recoveryMySQLJournal{Report: RecoveryMySQLReport{SetID: strings.Repeat("8", 32)}, Servers: map[string]recoveryMySQLServerState{}, Databases: map[string]recoveryMySQLDatabaseState{}})
	if strings.Contains(string(encoded), strings.Repeat("b", 64)) || strings.Contains(string(encoded), "password") {
		t.Fatal("journal contains secrets")
	}
}

func TestRecoveryMySQLPlanRejectsMismatchedInputs(t *testing.T) {
	for _, kind := range []string{"schema", "architecture", "snapshot_digest", "root_missing", "root_user", "credential_mode", "server_manifest", "database_state", "backup_missing", "backup_version", "backup_path", "account_scope", "account_role", "account_credential"} {
		t.Run(kind, func(t *testing.T) {
			v, m, mutate := recoveryMySQLPlanFixture(t)
			s := strings.Repeat("1", 32)
			d := strings.Repeat("2", 32)
			a := strings.Repeat("4", 32)
			switch kind {
			case "schema":
				v.manifest.Schema = 52
			case "architecture":
				v.manifest.Arch = "unsupported"
			case "snapshot_digest":
				m.Snapshot.SHA256 = strings.Repeat("f", 64)
			case "root_missing":
				delete(v.files, "etc/panel/mysql/"+s+"/root.json")
			case "root_user":
				v.files["etc/panel/mysql/"+s+"/root.json"] = []byte(`{"username":"foreign","password":"` + strings.Repeat("b", 64) + `"}`)
			case "credential_mode":
				for i := range v.manifest.Entries {
					if strings.HasSuffix(v.manifest.Entries[i].Path, "root.json") {
						v.manifest.Entries[i].Mode = 0644
					}
				}
			case "server_manifest":
				v.files["etc/panel/mysql/"+s+"/instance.json"] = []byte(`{}`)
			case "database_state":
				mutate("UPDATE mysql_databases SET status='ready' WHERE id=?", d)
			case "backup_missing":
				m.Members = nil
			case "backup_version":
				m.Members[0].MySQL.Version = "8.0.46"
			case "backup_path":
				m.Members[0].Path = "backups/mysql/foreign.sql"
			case "account_scope":
				mutate("UPDATE mysql_accounts SET database_ids=? WHERE id=?", `["`+strings.Repeat("9", 32)+`"]`, a)
			case "account_role":
				mutate("UPDATE mysql_accounts SET role='root' WHERE id=?", a)
			case "account_credential":
				delete(v.files, "etc/panel/mysql/"+s+"/accounts/"+a+"/pending-"+strings.Repeat("5", 32)+".json")
			}
			if _, err := buildRecoveryMySQLPlan(context.Background(), v, m); err == nil {
				t.Fatal("mismatched recovery inputs accepted")
			}
		})
	}
}

func TestRecoveryMySQLDumpDigestIgnoresOnlyTimestampAndBoundsLines(t *testing.T) {
	data := "-- dump header\nCREATE TABLE t(a TEXT);\nINSERT INTO t VALUES ('" + strings.Repeat("x", 300000) + "');\n/*!40101 SET SQL_MODE=''; */\n"
	left, err := recoveryMySQLDumpDigest(strings.NewReader(data + "-- Dump completed on 2026-01-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	right, err := recoveryMySQLDumpDigest(strings.NewReader(data + "-- Dump completed on 2026-10-13\n"))
	if err != nil || left != right {
		t.Fatal("timestamp normalization", err)
	}
	want := sha256.Sum256([]byte(data))
	if left != hex.EncodeToString(want[:]) {
		t.Fatal("SQL content was dropped")
	}
	changed, _ := recoveryMySQLDumpDigest(strings.NewReader(strings.Replace(data, "CREATE TABLE", "DROP TABLE", 1)))
	if changed == left {
		t.Fatal("SQL modification not detected")
	}
}

func TestRecoveryMySQLStagedMemberRejectsTamperLinksAndWrongMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root staged member checks")
	}
	data := []byte("CREATE TABLE actual(id INT);\n")
	sum := sha256.Sum256(data)
	for _, kind := range []string{"valid", "tampered", "symlink", "hardlink", "world_readable"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			name := "archive.sql"
			path := filepath.Join(base, name)
			os.WriteFile(path, data, 0600)
			switch kind {
			case "tampered":
				os.WriteFile(path, []byte("wrong"), 0600)
			case "symlink":
				os.Rename(path, path+"-original")
				os.Symlink(path+"-original", path)
			case "hardlink":
				os.Link(path, path+"-other")
			case "world_readable":
				os.Chmod(path, 0644)
			}
			m := recoverySetMember{Path: name, MySQL: &core.DatabaseBackup{Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}}
			f, err := openRecoveryStagedMember(context.Background(), base, m)
			if f != nil {
				f.Close()
			}
			if (err == nil) != (kind == "valid") {
				t.Fatal(kind, err)
			}
		})
	}
}

func TestRecoveryMySQLActualSnapshotInputsAcceptance(t *testing.T) {
	stage, pass := os.Getenv("PANEL_MYSQL_RECOVERY_STAGE"), os.Getenv("PANEL_MYSQL_RECOVERY_PASS_FILE")
	if os.Geteuid() != 0 || stage == "" || pass == "" {
		t.Skip("explicit authenticated real snapshot acceptance")
	}
	_, m, p, err := loadRecoveryMySQLInputs(context.Background(), stage, pass)
	if err != nil {
		t.Fatal(err)
	}
	quarantined := 0
	for _, d := range p.Databases {
		if d.Status == "quarantined" {
			quarantined++
		}
	}
	t.Logf("authenticated set %s: servers=%d databases=%d accounts=%d quarantined=%d", m.ID, len(p.Servers), len(p.Databases), len(p.Accounts), quarantined)
}
