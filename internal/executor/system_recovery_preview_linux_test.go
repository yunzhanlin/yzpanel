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

func recoveryTestSnapshot(t *testing.T, extra string) verifiedSystemBundle {
	t.Helper()
	name := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", name)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE schema_migrations(version INTEGER); INSERT INTO schema_migrations VALUES(52);
CREATE TABLE runtime_versions(id TEXT,family TEXT,version TEXT);
CREATE TABLE runtime_installations(id TEXT,version_id TEXT,architecture TEXT);
INSERT INTO runtime_versions VALUES('v1','mysql','8.4.11'); INSERT INTO runtime_installations VALUES('mysql-8.4.11','v1','amd64');
CREATE TABLE sites(id TEXT,name TEXT,php_version_id TEXT,status TEXT);
INSERT INTO sites VALUES('11111111111111111111111111111111','snapshot site','php-8.4.22','running'),('22222222222222222222222222222222','archived site','','archived');
CREATE TABLE site_backups(id TEXT,site_id TEXT,format TEXT,files INTEGER,source_bytes INTEGER,bytes INTEGER,sha256 TEXT,created_at TEXT);
CREATE TABLE mysql_servers(id TEXT,name TEXT,release_id TEXT);
INSERT INTO mysql_servers VALUES('33333333333333333333333333333333','instance-one','mysql-8.4.11'),('44444444444444444444444444444444','instance-two','mysql-8.4.11');
CREATE TABLE mysql_databases(id TEXT,name TEXT,server_id TEXT);
INSERT INTO mysql_databases VALUES('55555555555555555555555555555555','same_name','33333333333333333333333333333333'),('66666666666666666666666666666666','same_name','44444444444444444444444444444444');
CREATE TABLE mysql_backups(id TEXT,database_id TEXT,server_id TEXT,version TEXT,bytes INTEGER,sha256 TEXT,created_at TEXT);
INSERT INTO mysql_backups VALUES('77777777777777777777777777777777','55555555555555555555555555555555','33333333333333333333333333333333','8.4.11',10,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-10-11T00:00:00Z');
INSERT INTO mysql_backups VALUES('88888888888888888888888888888888','55555555555555555555555555555555','33333333333333333333333333333333','8.0.46',10,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','2026-10-12T00:00:00Z');
CREATE TABLE mariadb_schedule_backups(id TEXT,database_id TEXT,instance_id TEXT,database_name TEXT,release_id TEXT,bytes INTEGER,sha256 TEXT,created_at TEXT);` + extra)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return verifiedSystemBundle{manifest: systemBackupManifest{Schema: 52, Arch: runtime.GOARCH, CreatedAt: "2026-10-12T01:00:00Z"}, files: map[string][]byte{"var/lib/panel/panel.db": raw}, digest: strings.Repeat("c", 64)}
}

func TestRecoveryPreviewUsesAuthenticatedSnapshot(t *testing.T) {
	v := recoveryTestSnapshot(t, "")
	report, items, err := recoverySnapshotInventory(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	if report.ArchivedSitesExcluded != 1 || len(items) != 3 || len(report.Runtimes) != 1 || items[0].item.Name != "snapshot site" {
		t.Fatalf("inventory mismatch: %+v %+v", report, items)
	}
	if items[1].item.BackupID != "88888888888888888888888888888888" || items[1].item.ParentID != "33333333333333333333333333333333" || items[2].item.BackupID != "" {
		t.Fatal("latest snapshot/instance association lost", items)
	}
	report, err = verifyRecoveryCandidates(context.Background(), report, items)
	if err != nil || report.Blocked != 3 || report.Components[1].Status != "version_mismatch" || report.Components[2].Status != "missing" || report.ReadyForWholeMachineRestore || report.DestinationWritten {
		t.Fatal("unsafe readiness or version fallback", report, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = verifyRecoveryCandidates(ctx, report, items); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestRecoveryPreviewMemoryAndInvalidSnapshot(t *testing.T) {
	v := recoveryTestSnapshot(t, "")
	db, err := openRecoverySnapshot(context.Background(), v.files["var/lib/panel/panel.db"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("DELETE FROM sites"); err == nil {
		t.Fatal("snapshot was writable")
	}
	var seq int
	var name, file string
	if err = db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &file); err != nil || file != "" {
		t.Fatal("snapshot is not in memory", file, err)
	}
	db.Close()
	wal := append([]byte(nil), v.files["var/lib/panel/panel.db"]...)
	wal[18], wal[19] = 2, 2
	db, err = openRecoverySnapshot(context.Background(), wal)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRow("SELECT count(*) FROM sites").Scan(&count); err != nil || count != 2 || wal[18] != 2 || wal[19] != 2 {
		t.Fatal("WAL snapshot or source mutation", count, err)
	}
	db.Close()

	for _, kind := range []string{"not_sqlite", "schema_mismatch", "bad_resource_id", "too_many_resources", "bad_mariadb_identity"} {
		t.Run(kind, func(t *testing.T) {
			v := recoveryTestSnapshot(t, "")
			switch kind {
			case "not_sqlite":
				v.files["var/lib/panel/panel.db"] = []byte("bad bytes")
			case "schema_mismatch":
				v.manifest.Schema = 51
			case "bad_resource_id":
				v = recoveryTestSnapshot(t, `UPDATE sites SET id='../escape' WHERE status='running';`)
			case "too_many_resources":
				v = recoveryTestSnapshot(t, `WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1001) INSERT INTO sites SELECT printf('%032x',x+1000),'bulk','','running' FROM n;`)
			case "bad_mariadb_identity":
				v.files["etc/panel/mariadb/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/databases/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"] = []byte(`{"database":{"id":"wrong"}}`)
			}
			if _, _, err := recoverySnapshotInventory(context.Background(), v); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}

func TestRecoveryPreviewChecksActualArchiveAndDoesNotWrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root-owned backup verification")
	}
	original := siteBackups
	siteBackups = filepath.Join(t.TempDir(), "backups")
	defer func() { siteBackups = original }()
	siteID, backupID := core.ID(), core.ID()
	dir := filepath.Join(siteBackups, siteID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := []byte("archive content verified by digest")
	hash := sha256.Sum256(raw)
	b := core.SiteBackup{ID: backupID, SiteID: siteID, Format: "zip", Files: 1, SourceBytes: 30, Bytes: int64(len(raw)), SHA256: hex.EncodeToString(hash[:]), CreatedAt: "2026-10-12T00:00:00Z"}
	meta, _ := json.Marshal(b)
	for name, data := range map[string][]byte{backupID + ".zip": raw, backupID + ".json": meta} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := recoveryCandidate{item: core.RecoveryComponent{Kind: "site", TargetID: siteID, BackupID: backupID}, site: &b}
	for _, kind := range []string{"valid", "hash_tamper", "metadata_mismatch", "leaf_link", "unsafe_mode"} {
		t.Run(kind, func(t *testing.T) {
			archive := filepath.Join(dir, backupID+".zip")
			if err := os.Remove(archive); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(archive, raw, 0600); err != nil {
				t.Fatal(err)
			}
			candidate := c
			altered := b
			switch kind {
			case "hash_tamper":
				if err := os.WriteFile(archive, []byte(strings.Repeat("x", len(raw))), 0600); err != nil {
					t.Fatal(err)
				}
			case "metadata_mismatch":
				altered.Files++
				candidate.site = &altered
			case "leaf_link":
				if err := os.Remove(archive); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(dir, backupID+".json"), archive); err != nil {
					t.Fatal(err)
				}
			case "unsafe_mode":
				if err := os.Chmod(archive, 0644); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(archive)
			if err != nil {
				t.Fatal(err)
			}
			report, err := verifyRecoveryCandidates(context.Background(), core.SystemRecoveryPreview{}, []recoveryCandidate{candidate})
			if err != nil || len(report.Components) != 1 || (report.Components[0].Status == "verified") != (kind == "valid") || report.ReadyForWholeMachineRestore || report.DestinationWritten {
				t.Fatal(report, err)
			}
			after, err := os.Lstat(archive)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() {
				t.Fatal("preview changed archive", err)
			}
		})
	}
}
