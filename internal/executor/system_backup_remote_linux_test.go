//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSystemRemoteArtifactIdentityAndDescriptorBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root encrypted archive source")
	}
	for _, kind := range []string{"valid_amd64", "valid_arm64", "valid_v2", "missing_system", "mixed_database", "mixed_site", "mixed_mariadb", "wrong_kind", "bad_copy_ID", "bad_archive_ID", "bad_format", "bad_schema", "bad_arch", "bad_file_count", "bad_bytes", "bad_digest", "public_mode", "symlink", "linked_ancestor", "hardlink", "FIFO", "foreign_owner"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			id := core.ID()
			data := []byte("opaque encrypted archive bytes")
			sum := sha256.Sum256(data)
			b := core.SystemBackup{ID: id, Format: "panel-backup-v1", Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Files: 2, Schema: 51, Arch: "amd64"}
			in := core.RemoteBackupRequest{CopyID: core.ID(), Kind: "system", System: &b}
			file := filepath.Join(base, id+".pbackup")
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "valid_v2":
				b.Format = "panel-backup-v2"
			case "valid_arm64":
				b.Arch = "arm64"
			case "missing_system":
				in.System = nil
			case "mixed_database":
				in.Database = &core.DatabaseBackup{}
			case "mixed_site":
				in.Site = &core.SiteBackup{}
			case "mixed_mariadb":
				in.MariaDB = &core.MariaDBBackup{}
			case "wrong_kind":
				in.Kind = "site"
			case "bad_copy_ID":
				in.CopyID = "../escape"
			case "bad_archive_ID":
				b.ID = "../escape"
			case "bad_format":
				b.Format = "zip"
			case "bad_schema":
				b.Schema = 0
			case "bad_arch":
				b.Arch = "unknown"
			case "bad_file_count":
				b.Files = 1
			case "bad_bytes":
				b.Bytes++
			case "bad_digest":
				b.SHA256 = core.Hash("different")
			case "public_mode":
				if err := os.Chmod(file, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(file, file+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(file+".original", file); err != nil {
					t.Fatal(err)
				}
			case "linked_ancestor":
				link := filepath.Join(base, "link")
				if err := os.Symlink(base, link); err != nil {
					t.Fatal(err)
				}
				base = link
			case "hardlink":
				if err := os.Link(file, file+".other"); err != nil {
					t.Fatal(err)
				}
			case "FIFO":
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(file, 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign_owner":
				if err := os.Chown(file, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			f, target, name, size, digest, err := openRemoteSystemBackupAt(base, in)
			if kind != "valid_amd64" && kind != "valid_arm64" && kind != "valid_v2" {
				if err == nil || f != nil {
					if f != nil {
						f.Close()
					}
					t.Fatal("ambiguous or unsafe remote artifact opened")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			raw, err := io.ReadAll(f)
			if err != nil || !bytes.Equal(raw, data) || target != b.ID || name != id+".pbackup" || size != b.Bytes || digest != b.SHA256 {
				t.Fatal("verified encrypted archive changed or descriptor not rewound")
			}
		})
	}
}
