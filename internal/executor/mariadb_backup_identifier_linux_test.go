//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// A cleanup receipt permanently reserves its identifier, including when a
// manifest reappears. Creation must neither acknowledge nor recreate it.
func TestMariaDBBackupCreationRejectsDeletionIdentifiers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	for _, kind := range []string{"pending_existing", "deleted_existing", "pending_absent", "deleted_absent", "invalid_receipt", "linked_receipt", "dangling_receipt", "public_receipt", "hardlinked_receipt", "directory_receipt"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			old := mariadbBackupsRoot
			mariadbBackupsRoot = base
			t.Cleanup(func() { mariadbBackupsRoot = old })
			iid, id, did := core.ID(), core.ID(), core.ID()
			dir := filepath.Join(base, iid)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			payload := []byte("SELECT 'own identifier fixture';\n")
			sum := sha256.Sum256(payload)
			b := core.MariaDBBackup{ID: id, DatabaseID: did, InstanceID: iid, DatabaseName: "identifier_probe", Version: "11.4.13", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), CreatedAt: core.Now()}
			receipt := filepath.Join(dir, ".deleted-"+id+".json")
			state := "pending"
			if strings.HasPrefix(kind, "deleted_") {
				state = "deleted"
			}
			raw, _ := json.Marshal(mariaDBDeletionReceipt{Backup: b, State: state})
			if kind == "invalid_receipt" {
				raw = []byte("invalid retained receipt\n")
			}
			if err := os.WriteFile(receipt, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(kind, "_existing") {
				meta, _ := json.Marshal(b)
				for n, content := range map[string][]byte{id + ".sql": payload, id + ".json": meta} {
					if err := os.WriteFile(filepath.Join(dir, n), content, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			switch kind {
			case "linked_receipt", "dangling_receipt":
				if err := os.Rename(receipt, receipt+".original"); err != nil {
					t.Fatal(err)
				}
				target := filepath.Base(receipt) + ".original"
				if kind == "dangling_receipt" {
					target = "missing"
				}
				if err := os.Symlink(target, receipt); err != nil {
					t.Fatal(err)
				}
			case "public_receipt":
				if err := os.Chmod(receipt, 0644); err != nil {
					t.Fatal(err)
				}
			case "hardlinked_receipt":
				if err := os.Link(receipt, receipt+".original"); err != nil {
					t.Fatal(err)
				}
			case "directory_receipt":
				if err := os.Remove(receipt); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(receipt, 0700); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			identities := map[string]os.FileInfo{}
			contents := map[string][]byte{}
			links := map[string]string{}
			for _, entry := range entries {
				name := filepath.Join(dir, entry.Name())
				info, err := os.Lstat(name)
				if err != nil {
					t.Fatal(err)
				}
				identities[name] = info
				if info.Mode().IsRegular() {
					contents[name], err = os.ReadFile(name)
				} else if info.Mode()&os.ModeSymlink != 0 {
					links[name], err = os.Readlink(name)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			instance := core.MariaDBInstance{ID: iid, Name: "identifier probe", ReleaseID: "mariadb-11.4.13", Port: 13887, MemoryMB: 128}
			manifest := mariaDBDatabaseManifest{Database: core.MariaDBDatabase{ID: did, InstanceID: iid, Name: b.DatabaseName, Username: "mdb_0123456789abcdef0123", CreatedAt: core.Now()}}
			_, err = createMariaDBBackupFor(context.Background(), manifest, instance, id)
			if err == nil || !strings.Contains(err.Error(), "清理回执") {
				t.Errorf("cleanup identifier reached retry or dump: %v", err)
			}
			for name, before := range identities {
				after, err := os.Lstat(name)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Errorf("retained member identity or mode changed: %s", filepath.Base(name))
				}
				if content, ok := contents[name]; ok {
					got, err := os.ReadFile(name)
					if err != nil || !bytes.Equal(content, got) {
						t.Errorf("retained member bytes changed: %s", filepath.Base(name))
					}
				}
				if target, ok := links[name]; ok {
					got, err := os.Readlink(name)
					if err != nil || target != got {
						t.Errorf("retained link changed: %s", filepath.Base(name))
					}
				}
			}
			if !strings.HasSuffix(kind, "_existing") {
				for _, ext := range []string{".sql", ".json", ".sql.part"} {
					if _, err := os.Lstat(filepath.Join(dir, id+ext)); !os.IsNotExist(err) {
						t.Errorf("cleanup identifier created member %s", ext)
					}
				}
			}
		})
	}
}
