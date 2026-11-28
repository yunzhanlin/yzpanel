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
func TestSiteBackupRetentionInterruptedBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private backup ownership requires isolated Linux root")
	}
	for _, kind := range []string{"missing_archive", "missing_metadata", "missing_both", "changed_archive", "linked_archive", "changed_metadata", "linked_receipt", "completed_linked_server"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			previous := siteBackups
			siteBackups = base
			t.Cleanup(func() { siteBackups = previous })
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			data := []byte("SELECT 'retained private original';\n")
			sum := sha256.Sum256(data)
			b := core.SiteBackup{ID: core.ID(), SiteID: core.ID(), Format: "zip", Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
			dir := filepath.Join(base, b.SiteID)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			archivePath, metaPath := filepath.Join(dir, b.ID+".zip"), filepath.Join(dir, b.ID+".json")
			receiptPath := filepath.Join(dir, ".deleted-"+b.ID+".json")
			write := func(path string, v []byte) {
				t.Helper()
				if err := os.WriteFile(path, v, 0600); err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := json.Marshal(b)
			write(archivePath, data)
			write(metaPath, raw)
			receipt := siteBackupDeletionReceipt{Backup: b, State: "pending"}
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
			if kind == "missing_archive" || kind == "missing_both" || kind == "changed_metadata" {
				remove(archivePath)
			}
			if kind == "missing_metadata" || kind == "missing_both" || kind == "changed_archive" || kind == "linked_archive" {
				remove(metaPath)
			}
			switch kind {
			case "changed_archive":
				changed := append([]byte{}, data...)
				changed[0] ^= 1
				write(archivePath, changed)
			case "changed_metadata":
				wrong := b
				wrong.SiteID = core.ID()
				raw, _ = json.Marshal(wrong)
				write(metaPath, raw)
			case "linked_archive":
				rename(archivePath, archivePath+".original")
				link(filepath.Base(archivePath)+".original", archivePath)
			case "linked_receipt":
				rename(receiptPath, receiptPath+".original")
				link(filepath.Base(receiptPath)+".original", receiptPath)
			case "completed_linked_server":
				rename(dir, dir+".original")
				link(b.SiteID+".original", dir)
			}
			before := map[string]os.FileInfo{}
			contents := map[string][]byte{}
			for _, name := range []string{archivePath, metaPath, receiptPath, archivePath + ".original", receiptPath + ".original"} {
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
			err := deleteVerifiedSiteBackup(context.Background(), b)
			valid := kind == "missing_archive" || kind == "missing_metadata" || kind == "missing_both"
			if valid {
				if err != nil {
					t.Fatal("valid interrupted cleanup rejected", err)
				}
				for _, name := range []string{archivePath, metaPath} {
					if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
						t.Fatal("verified remaining member not removed", e)
					}
				}
				if err = deleteVerifiedSiteBackup(context.Background(), b); err != nil {
					t.Fatal("completed replay failed", err)
				}
				var actual siteBackupDeletionReceipt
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
