//go:build linux

package executor

import (
	"bytes"
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryHistorySnapshotRetainsOldVersionsAndControlArchives(t *testing.T) {
	v := recoveryTestSnapshot(t, `CREATE TABLE system_backups(id TEXT,format TEXT,bytes INTEGER,sha256 TEXT,files INTEGER,schema_version INTEGER,architecture TEXT,created_at TEXT);
INSERT INTO system_backups VALUES('99999999999999999999999999999999','panel-backup-v1',120,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',10,51,'amd64','2026-10-11T00:00:00Z');`)
	preview, candidates, err := recoveryScopeInventory(context.Background(), v, recoveryHistoryScope)
	if err != nil || len(candidates) != 3 || preview.ReadyForWholeMachineRestore {
		t.Fatal("history inventory", err)
	}
	members, err := recoverySetMembers(candidates)
	if err != nil || members[0].MySQL.Version != "8.4.11" || members[1].MySQL.Version != "8.0.46" || members[2].System.Schema != 51 {
		t.Fatal("history discarded a source version or control archive", err)
	}
	if members[2].Path != "backups/system/99999999999999999999999999999999.pbackup" {
		t.Fatal("system archive path differs")
	}
	if _, _, err = recoveryScopeInventory(context.Background(), v, "unknown"); err == nil {
		t.Fatal("unknown history scope accepted")
	}
}

func TestRecoveryHistorySystemIdentityBoundsAndConflicts(t *testing.T) {
	for _, kind := range []string{"valid", "id", "format", "size", "digest", "schema", "arch", "time", "files", "conflict"} {
		t.Run(kind, func(t *testing.T) {
			b := core.SystemBackup{ID: strings.Repeat("a", 32), Format: "panel-backup-v1", Bytes: 10, SHA256: strings.Repeat("b", 64), Files: 1, Schema: 51, Arch: "amd64", CreatedAt: "2026-10-12T00:00:00Z"}
			switch kind {
			case "id":
				b.ID = "../bad"
			case "format":
				b.Format = "unknown"
			case "size":
				b.Bytes = systemBackupMax + 1
			case "digest":
				b.SHA256 = strings.Repeat("z", 64)
			case "schema":
				b.Schema = 0
			case "arch":
				b.Arch = "unknown"
			case "time":
				b.CreatedAt = "invalid"
			case "files":
				b.Files = 0
			}
			c := recoveryCandidate{item: core.RecoveryComponent{Kind: "system"}, system: &b}
			if kind == "conflict" {
				c.mysql = &core.DatabaseBackup{}
			}
			members, err := recoverySetMembers([]recoveryCandidate{c})
			if (err == nil) != (kind == "valid") {
				t.Fatal("invalid identity accepted", err)
			}
			if kind == "valid" {
				p, e := recoveryBackupDestination(members[0])
				if e != nil || p.owner != "" || len(p.metadata) != 0 || p.base != systemBackupDir {
					t.Fatal("control archive was mapped as SQL metadata", e)
				}
				members[0].Path = "backups/system/other.pbackup"
				if _, e = recoveryBackupDestination(members[0]); e == nil {
					t.Fatal("foreign path accepted")
				}
			}
		})
	}
}

func TestRecoveryHistoryControlCipherPublishesWithoutJSONSidecar(t *testing.T) {
	p, dir := backupRecoveryDirectory(t)
	data := []byte("opaque historical encrypted control archive")
	m := recoverySetMember{Kind: "system", System: &core.SystemBackup{Bytes: int64(len(data)), SHA256: backupRecoveryHash(data)}}
	plan := recoveryBackupTarget{base: p, name: "probe.pbackup"}
	if err := publishRecoveryArchiveMember(context.Background(), dir, plan, m, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(p)
	if err != nil || len(files) != 1 || files[0].Name() != "probe.pbackup" {
		t.Fatal("cipher archive skipped or empty JSON sidecar created")
	}
	got, err := os.ReadFile(filepath.Join(p, "probe.pbackup"))
	if err != nil || !bytes.Equal(data, got) {
		t.Fatal("cipher bytes changed")
	}
	st, _ := os.Stat(filepath.Join(p, "probe.pbackup"))
	if err = publishRecoveryArchiveMember(context.Background(), dir, plan, m, bytes.NewReader([]byte("untrusted replacement"))); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(p, "probe.pbackup"))
	if !os.SameFile(st, after) {
		t.Fatal("completed cipher archive replaced")
	}
}
