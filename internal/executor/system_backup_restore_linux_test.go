//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const restoreTestPass = "restore-boundary-test-passphrase"

func restoreFixture(t *testing.T) (systemBackupManifest, map[string][]byte) {
	t.Helper()
	contents := map[string][]byte{"var/lib/panel/panel.db": []byte("isolated database bytes"), "var/lib/panel/credential-key": bytes.Repeat([]byte{42}, 32), "etc/panel/certs/site.key": []byte("isolated private key")}
	m := systemBackupManifest{Format: "panel-backup-v1", CreatedAt: "2026-10-12T00:00:00Z", Schema: 21, Arch: runtime.GOARCH}
	for _, name := range []string{"var/lib/panel/panel.db", "var/lib/panel/credential-key", "etc/panel/certs/site.key"} {
		sum := sha256.Sum256(contents[name])
		m.Entries = append(m.Entries, systemBackupEntry{Path: name, Mode: 0600, Size: int64(len(contents[name])), SHA256: hex.EncodeToString(sum[:])})
	}
	return m, contents
}

func restoreFixtureCipher(t *testing.T, m systemBackupManifest, contents map[string][]byte, extraName string, tail []byte, corruptCRC bool) []byte {
	t.Helper()
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	tw := tar.NewWriter(gz)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(raw))}); err != nil {
		t.Fatal(err)
	}
	if _, err = tw.Write(raw); err != nil {
		t.Fatal(err)
	}
	for _, e := range m.Entries {
		body := contents[e.Path]
		if err = tw.WriteHeader(&tar.Header{Name: e.Path, Mode: int64(e.Mode), Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err = tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if extraName != "" {
		if err = tw.WriteHeader(&tar.Header{Name: extraName, Mode: 0600, Size: 1}); err != nil {
			t.Fatal(err)
		}
		if _, err = tw.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	if err = tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = gz.Write(tail); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	plain := compressed.Bytes()
	if corruptCRC {
		plain[len(plain)-8] ^= 1
	}
	cipher, err := encryptSystemBundle(plain, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func TestSystemRestoreValidatesWholeArchive(t *testing.T) {
	for _, kind := range []string{"valid", "last_digest", "last_mode", "missing_key", "outside_scope", "noncanonical", "duplicate", "file_directory_conflict", "bad_schema", "bad_arch", "bad_created_at", "extra_file", "trailing_tar_data", "gzip_crc"} {
		t.Run(kind, func(t *testing.T) {
			m, contents := restoreFixture(t)
			extra := ""
			var tail []byte
			switch kind {
			case "last_digest":
				m.Entries[2].SHA256 = strings.Repeat("0", 64)
			case "last_mode":
				m.Entries[2].Mode = 04600
			case "missing_key":
				m.Entries = append(m.Entries[:1], m.Entries[2:]...)
			case "outside_scope", "noncanonical":
				name := "etc/shadow"
				if kind == "noncanonical" {
					name = "etc/panel/./certs/site.key"
				}
				contents[name] = contents[m.Entries[2].Path]
				m.Entries[2].Path = name
			case "duplicate":
				m.Entries = append(m.Entries, m.Entries[2])
			case "file_directory_conflict":
				name := "etc/panel/certs/site.key/child"
				contents[name] = contents[m.Entries[2].Path]
				e := m.Entries[2]
				e.Path = name
				m.Entries = append(m.Entries, e)
			case "bad_schema":
				m.Schema = 0
			case "bad_arch":
				m.Arch = "unknown"
			case "bad_created_at":
				m.CreatedAt = "invalid"
			case "extra_file":
				extra = "etc/panel/extra"
			case "trailing_tar_data":
				tail = []byte("unverified trailing payload")
			}
			v, err := verifySystemBundle(restoreFixtureCipher(t, m, contents, extra, tail, kind == "gzip_crc"), restoreTestPass)
			if kind == "valid" {
				if err != nil || len(v.manifest.Entries) != 3 || v.bytes != int64(len(contents[m.Entries[0].Path])+len(contents[m.Entries[1].Path])+len(contents[m.Entries[2].Path])) {
					t.Fatalf("valid backup rejected: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid complete archive accepted")
			}
		})
	}
}

func TestSystemRestoreInputAndDestinationBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned offline restoration requires Root")
	}
	base := t.TempDir()
	m, contents := restoreFixture(t)
	cipher := restoreFixtureCipher(t, m, contents, "", nil, false)
	bundle := filepath.Join(base, "control.pbackup")
	pass := filepath.Join(base, "pass")
	dest := filepath.Join(base, "dest")
	if err := os.WriteFile(bundle, cipher, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pass, []byte(restoreTestPass+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"valid_inspection", "pass_symlink", "pass_hardlink", "pass_public", "pass_owner", "pass_oversized", "pass_fifo", "bundle_symlink", "bundle_hardlink", "bundle_public", "bundle_owner", "bundle_fifo", "linked_ancestor", "destination_symlink", "destination_public", "destination_owner", "destination_not_empty", "late_digest_no_writes"} {
		t.Run(kind, func(t *testing.T) {
			p, b, d := pass, bundle, dest
			scratch := filepath.Join(base, kind)
			if err := os.Mkdir(scratch, 0700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "pass_symlink", "bundle_symlink":
				n := filepath.Join(scratch, "link")
				target := pass
				if kind == "bundle_symlink" {
					target = bundle
				}
				if err := os.Symlink(target, n); err != nil {
					t.Fatal(err)
				}
				if kind == "pass_symlink" {
					p = n
				} else {
					b = n
				}
			case "pass_hardlink", "bundle_hardlink":
				n := filepath.Join(scratch, "hard")
				target := pass
				if kind == "bundle_hardlink" {
					target = bundle
				}
				if err := os.Link(target, n); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(n)
				if kind == "pass_hardlink" {
					p = n
				} else {
					b = n
				}
			case "pass_public", "pass_owner", "pass_oversized", "bundle_public", "bundle_owner":
				n := filepath.Join(scratch, "input")
				body := []byte(restoreTestPass)
				if strings.HasPrefix(kind, "bundle") {
					body = cipher
				}
				if kind == "pass_oversized" {
					body = bytes.Repeat([]byte{'x'}, 259)
				}
				if err := os.WriteFile(n, body, 0600); err != nil {
					t.Fatal(err)
				}
				if strings.HasSuffix(kind, "public") {
					if err := os.Chmod(n, 0644); err != nil {
						t.Fatal(err)
					}
				}
				if strings.HasSuffix(kind, "owner") {
					if err := os.Chown(n, 65534, 65534); err != nil {
						t.Fatal(err)
					}
				}
				if strings.HasPrefix(kind, "pass") {
					p = n
				} else {
					b = n
				}
			case "pass_fifo", "bundle_fifo":
				n := filepath.Join(scratch, "fifo")
				if err := unix.Mkfifo(n, 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "pass_fifo" {
					p = n
				} else {
					b = n
				}
			case "linked_ancestor":
				n := filepath.Join(scratch, "linked")
				if err := os.Symlink(base, n); err != nil {
					t.Fatal(err)
				}
				b = filepath.Join(n, "control.pbackup")
			case "destination_symlink":
				d = filepath.Join(scratch, "dest-link")
				if err := os.Symlink(dest, d); err != nil {
					t.Fatal(err)
				}
			case "destination_public", "destination_owner", "destination_not_empty":
				d = filepath.Join(scratch, "dest")
				mode := os.FileMode(0700)
				if kind == "destination_public" {
					mode = 0755
				}
				if err := os.Mkdir(d, mode); err != nil {
					t.Fatal(err)
				}
				if kind == "destination_public" {
					if err := os.Chmod(d, 0755); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "destination_owner" {
					if err := os.Chown(d, 65534, 65534); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "destination_not_empty" {
					if err := os.WriteFile(filepath.Join(d, "original"), []byte("keep"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "late_digest_no_writes":
				m.Entries[2].SHA256 = strings.Repeat("0", 64)
				b = filepath.Join(scratch, "bad.pbackup")
				if err := os.WriteFile(b, restoreFixtureCipher(t, m, contents, "", nil, false), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "valid_inspection" {
				report, err := InspectSystemBackup(b, p)
				if err != nil || report.Scope != "panel-control-metadata" || report.Files != 3 || report.DestinationWritten || report.WholeMachineRecovery || len(report.SeparateBackupsRequired) != 2 {
					t.Fatalf("inspection=%+v error=%v", report, err)
				}
			} else if err := RestoreSystemBackup(b, p, d); err == nil {
				t.Fatal("unsafe input/destination accepted")
			}
			entries, err := os.ReadDir(dest)
			if err != nil || len(entries) != 0 {
				t.Fatalf("original empty root mutated: %v, %v", entries, err)
			}
			if kind == "destination_not_empty" {
				raw, err := os.ReadFile(filepath.Join(d, "original"))
				if err != nil || string(raw) != "keep" {
					t.Fatal("existing file overwritten")
				}
			}
		})
	}
}

func TestSystemRestoreWritesPinnedRootAndRollsBackOwnedFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned offline restoration requires Root")
	}
	for _, kind := range []string{"renamed_anchor", "foreign_file_conflict"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			dest := filepath.Join(base, "dest")
			if err := os.Mkdir(dest, 0700); err != nil {
				t.Fatal(err)
			}
			anchor, err := openPrivateBackupRoot(dest)
			if err != nil {
				t.Fatal(err)
			}
			defer anchor.Close()
			m, contents := restoreFixture(t)
			v, err := verifySystemBundle(restoreFixtureCipher(t, m, contents, "", nil, false), restoreTestPass)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "renamed_anchor" {
				moved := filepath.Join(base, "original")
				if err = os.Rename(dest, moved); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(dest, 0700); err != nil {
					t.Fatal(err)
				}
				if err = writeVerifiedSystemBundle(anchor, v, 65534, 65534); err != nil {
					t.Fatal(err)
				}
				entries, err := os.ReadDir(dest)
				if err != nil || len(entries) != 0 {
					t.Fatal("replacement root was written")
				}
				for _, e := range m.Entries {
					raw, err := os.ReadFile(filepath.Join(moved, e.Path))
					if err != nil || !bytes.Equal(raw, contents[e.Path]) {
						t.Fatalf("pinned file %s: %v", e.Path, err)
					}
				}
			} else {
				// A conflicting root entry arrives after the empty-root check. Earlier
				// newly-created DB/key files must be removed, preserving the stranger.
				foreign := filepath.Join(dest, "etc")
				if err = os.WriteFile(foreign, []byte("unrelated original"), 0600); err != nil {
					t.Fatal(err)
				}
				if err = writeVerifiedSystemBundle(anchor, v, 65534, 65534); err == nil {
					t.Fatal("foreign file conflict accepted")
				}
				raw, err := os.ReadFile(foreign)
				if err != nil || string(raw) != "unrelated original" {
					t.Fatal("foreign file damaged")
				}
				if _, err = os.Stat(filepath.Join(dest, "var")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("partial restored secrets retained: %v", err)
				}
			}
		})
	}
}
