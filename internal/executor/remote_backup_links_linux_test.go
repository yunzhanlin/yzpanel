//go:build linux

package executor

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestRemoteBackupContainedLinksRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private backup ownership requires isolated Linux root")
	}
	for _, family := range []string{"site", "mariadb"} {
		for _, boundary := range []string{"content", "metadata", "directory", "ancestor"} {
			t.Run(family+"_"+boundary, func(t *testing.T) {
				parent := t.TempDir()
				base := filepath.Join(parent, "original", "root")
				target, id := core.ID(), core.ID()
				dir := filepath.Join(base, target)
				if e := os.MkdirAll(dir, 0700); e != nil {
					t.Fatal(e)
				}
				previousSite, previousMaria := siteBackups, mariadbBackupsRoot
				siteBackups, mariadbBackupsRoot = base, base
				t.Cleanup(func() { siteBackups, mariadbBackupsRoot = previousSite, previousMaria })
				content := []byte("SELECT 'private remote source';\n")
				suffix := ".sql"
				if family == "site" {
					var archive bytes.Buffer
					writer := zip.NewWriter(&archive)
					entry, e := writer.Create("index.html")
					if e != nil {
						t.Fatal(e)
					}
					if _, e = entry.Write([]byte("private website archive")); e != nil {
						t.Fatal(e)
					}
					if e = writer.Close(); e != nil {
						t.Fatal(e)
					}
					content = archive.Bytes()
					suffix = ".zip"
				}
				sum := sha256.Sum256(content)
				sha := hex.EncodeToString(sum[:])
				req := core.RemoteBackupRequest{CopyID: core.ID(), Kind: family}
				var metadata []byte
				if family == "site" {
					b := core.SiteBackup{ID: id, SiteID: target, Format: "zip", Files: 1, SourceBytes: 23, Bytes: int64(len(content)), SHA256: sha, CreatedAt: core.Now()}
					req.Site = &b
					metadata, _ = json.Marshal(b)
				} else {
					b := core.MariaDBBackup{ID: id, InstanceID: target, DatabaseID: core.ID(), DatabaseName: "remote_probe", Version: "10.11.16", Bytes: int64(len(content)), SHA256: sha, CreatedAt: core.Now()}
					req.MariaDB = &b
					metadata, _ = json.Marshal(b)
				}
				for name, data := range map[string][]byte{id + suffix: content, id + ".json": metadata} {
					if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
						t.Fatal(e)
					}
				}
				file, _, _, n, s, e := openRemoteBackup(context.Background(), req)
				if e != nil {
					t.Fatal("normal remote source rejected", e)
				}
				got, e := io.ReadAll(file)
				file.Close()
				if e != nil || !bytes.Equal(got, content) || n != int64(len(content)) || s != sha {
					t.Fatal("normal remote descriptor bytes or SHA changed", e)
				}
				originalDir := dir
				if boundary == "directory" {
					if e = os.Rename(dir, dir+".original"); e != nil {
						t.Fatal(e)
					}
					originalDir = dir + ".original"
					if e = os.Symlink(target+".original", dir); e != nil {
						t.Fatal(e)
					}
				} else if boundary == "ancestor" {
					if e = os.Symlink("original", filepath.Join(parent, "alias")); e != nil {
						t.Fatal(e)
					}
					siteBackups, mariadbBackupsRoot = filepath.Join(parent, "alias", "root"), filepath.Join(parent, "alias", "root")
				} else {
					name := id + suffix
					if boundary == "metadata" {
						name = id + ".json"
					}
					if e = os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".original")); e != nil {
						t.Fatal(e)
					}
					if e = os.Symlink(name+".original", filepath.Join(dir, name)); e != nil {
						t.Fatal(e)
					}
				}
				identities := map[string]os.FileInfo{}
				originalBytes := map[string][]byte{}
				entries, e := os.ReadDir(originalDir)
				if e != nil {
					t.Fatal(e)
				}
				for _, entry := range entries {
					name := filepath.Join(originalDir, entry.Name())
					info, e := os.Lstat(name)
					if e != nil {
						t.Fatal(e)
					}
					identities[name] = info
					if info.Mode().IsRegular() {
						v, e := os.ReadFile(name)
						if e != nil {
							t.Fatal(e)
						}
						originalBytes[name] = v
					}
				}
				file, _, _, _, _, e = openRemoteBackup(context.Background(), req)
				if file != nil {
					file.Close()
				}
				if e == nil {
					t.Errorf("remote %s %s followed a contained link", family, boundary)
				}
				for name, info := range identities {
					after, e := os.Lstat(name)
					if e != nil || !os.SameFile(info, after) || after.Mode() != info.Mode() {
						t.Errorf("original identity or mode changed: %s", name)
						continue
					}
					if data, exists := originalBytes[name]; exists {
						v, e := os.ReadFile(name)
						if e != nil || !bytes.Equal(data, v) {
							t.Errorf("original backup bytes changed: %s", name)
						}
					}
				}
			})
		}
	}
}
