//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

// These model interrupted retention requests. Only the remaining, verified
// members of the original pair may be removed when a pending receipt exists.
func TestBackupRetentionInterruptedBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private backup ownership requires isolated Linux root")
	}
	for _, kind := range []string{"missing_sql", "missing_metadata", "missing_both", "changed_sql", "linked_sql", "changed_metadata", "linked_receipt", "completed_linked_server"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			data := []byte("SELECT 'retained private original';\n")
			sum := sha256.Sum256(data)
			b := core.DatabaseBackup{ID: core.ID(), ServerID: core.ID(), DatabaseID: core.ID(), Version: "8.4.11", Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
			dir := filepath.Join(base, b.ServerID)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			sqlPath, metaPath := filepath.Join(dir, b.ID+".sql"), filepath.Join(dir, b.ID+".json")
			receiptPath := filepath.Join(dir, ".deleted-"+b.ID+".json")
			write := func(path string, v []byte) {
				t.Helper()
				if err := os.WriteFile(path, v, 0600); err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := json.Marshal(b)
			write(sqlPath, data)
			write(metaPath, raw)
			receipt := backupDeletionReceipt{Backup: b, State: "pending"}
			if kind == "completed_linked_server" {
				receipt.State = "deleted"
			}
			receiptRaw, _ := json.Marshal(receipt)
			write(receiptPath, receiptRaw)
			remove := func(path string) {
				t.Helper()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			rename := func(a, z string) {
				t.Helper()
				if err := os.Rename(a, z); err != nil {
					t.Fatal(err)
				}
			}
			link := func(target, path string) {
				t.Helper()
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "missing_sql" || kind == "missing_both" || kind == "changed_metadata" {
				remove(sqlPath)
			}
			if kind == "missing_metadata" || kind == "missing_both" || kind == "changed_sql" || kind == "linked_sql" {
				remove(metaPath)
			}
			switch kind {
			case "changed_sql":
				changed := append([]byte{}, data...)
				changed[0] ^= 1
				write(sqlPath, changed)
			case "changed_metadata":
				wrong := b
				wrong.DatabaseID = core.ID()
				raw, _ = json.Marshal(wrong)
				write(metaPath, raw)
			case "linked_sql":
				rename(sqlPath, sqlPath+".original")
				link(filepath.Base(sqlPath)+".original", sqlPath)
			case "linked_receipt":
				rename(receiptPath, receiptPath+".original")
				link(filepath.Base(receiptPath)+".original", receiptPath)
			case "completed_linked_server":
				rename(dir, dir+".original")
				link(b.ServerID+".original", dir)
			}
			before := map[string]os.FileInfo{}
			contents := map[string][]byte{}
			for _, name := range []string{sqlPath, metaPath, receiptPath, sqlPath + ".original", receiptPath + ".original"} {
				info, err := os.Lstat(name)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				before[name] = info
				if info.Mode().IsRegular() {
					v, err := os.ReadFile(name)
					if err != nil {
						t.Fatal(err)
					}
					contents[name] = v
				}
			}
			err := deleteVerifiedBackup(context.Background(), base, b)
			valid := kind == "missing_sql" || kind == "missing_metadata" || kind == "missing_both"
			if valid {
				if err != nil {
					t.Fatal("valid interrupted cleanup rejected", err)
				}
				for _, name := range []string{sqlPath, metaPath} {
					if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
						t.Fatal("verified remaining member not removed", e)
					}
				}
				if err = deleteVerifiedBackup(context.Background(), base, b); err != nil {
					t.Fatal("completed replay failed", err)
				}
				var actual backupDeletionReceipt
				v, e := os.ReadFile(receiptPath)
				if e != nil || json.Unmarshal(v, &actual) != nil || actual.Backup != b || actual.State != "deleted" {
					t.Fatal("completed durable receipt missing", e)
				}
				return
			}
			if err == nil {
				t.Errorf("invalid interrupted cleanup accepted: %s", kind)
			}
			for name, info := range before {
				after, e := os.Lstat(name)
				if e != nil || !os.SameFile(info, after) || info.Mode() != after.Mode() {
					t.Errorf("rejected cleanup changed original identity/mode: %s (%v)", name, e)
					continue
				}
				if original, exists := contents[name]; exists {
					v, e := os.ReadFile(name)
					if e != nil || string(v) != string(original) {
						t.Errorf("rejected cleanup changed original bytes: %s", name)
					}
				}
			}
		})
	}
}

func TestBackupAncestorLinksRefusedForDownloadAndCompletedRetention(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private backup ownership requires isolated Linux root")
	}
	parent := privateFixtureDir(t)
	base := filepath.Join(parent, "original", "backup-root")
	b := core.DatabaseBackup{ID: core.ID(), ServerID: core.ID(), DatabaseID: core.ID(), Version: "8.0.46"}
	dir := filepath.Join(base, b.ServerID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("SELECT 'private ancestor';\n")
	sum := sha256.Sum256(data)
	b.Bytes, b.SHA256 = int64(len(data)), hex.EncodeToString(sum[:])
	raw, _ := json.Marshal(b)
	receipt, _ := json.Marshal(backupDeletionReceipt{Backup: b, State: "deleted"})
	for name, v := range map[string][]byte{b.ID + ".sql": data, b.ID + ".json": raw, ".deleted-" + b.ID + ".json": receipt} {
		if err := os.WriteFile(filepath.Join(dir, name), v, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := openVerifiedBackup(context.Background(), base, b)
	if err != nil {
		t.Fatal("normal absolute ancestors rejected", err)
	}
	f.Close()
	if err = os.Symlink("original", filepath.Join(parent, "alias")); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias", "backup-root")
	for _, action := range []string{"download", "completed_retention"} {
		t.Run(action, func(t *testing.T) {
			if action == "download" {
				file, _, e := openVerifiedBackup(context.Background(), alias, b)
				if file != nil {
					file.Close()
				}
				err = e
			} else {
				err = deleteVerifiedBackup(context.Background(), alias, b)
			}
			if err == nil {
				t.Fatal("backup ancestor link followed")
			}
			got, e := os.ReadFile(filepath.Join(dir, b.ID+".sql"))
			if e != nil || string(got) != string(data) {
				t.Fatal("original private SQL changed", e)
			}
		})
	}
}
