//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupContainedRelativeLinksRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private backup ownership requires isolated Linux root")
	}
	for _, kind := range []string{"sql", "metadata"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			data := []byte("SELECT 'original private backup';\n")
			sum := sha256.Sum256(data)
			b := core.DatabaseBackup{ID: core.ID(), ServerID: core.ID(), DatabaseID: core.ID(), Version: "8.4.11", Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), CreatedAt: core.Now()}
			dir := filepath.Join(base, b.ServerID)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string][]byte{b.ID + ".sql": data, b.ID + ".json": raw} {
				if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			f, actual, err := openVerifiedBackup(context.Background(), base, b)
			if err != nil {
				t.Fatal("normal private backup rejected", err)
			}
			got, err := io.ReadAll(f)
			f.Close()
			if err != nil || string(got) != string(data) || actual != b {
				t.Fatal("normal descriptor changed backup", err)
			}
			suffix := map[string]string{"sql": ".sql", "metadata": ".json"}[kind]
			name := b.ID + suffix
			original := filepath.Join(dir, name+".original")
			if err := os.Rename(filepath.Join(dir, name), original); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(original)
			if err != nil {
				t.Fatal(err)
			}
			originalBytes, err := os.ReadFile(original)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(name+".original", filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			f, _, err = openVerifiedBackup(context.Background(), base, b)
			if f != nil {
				f.Close()
			}
			if err == nil {
				t.Errorf("backup %s followed a contained relative link", kind)
			}
			after, err := os.Stat(original)
			if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0600 {
				t.Fatal("original backup identity or private mode changed", err)
			}
			afterBytes, err := os.ReadFile(original)
			if err != nil || string(afterBytes) != string(originalBytes) {
				t.Fatal("original backup bytes changed", err)
			}
		})
	}
}
