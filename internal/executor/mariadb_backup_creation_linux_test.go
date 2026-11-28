//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

// These artifacts are not ours to erase merely because their JSON cannot be
// read. Exercise the production retry before any database client can start.
func TestMariaDBBackupRetryPreservesUnverifiedArtifacts(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	for _, kind := range []string{"missing_metadata", "corrupt_metadata", "linked_metadata", "linked_sql", "linked_instance", "linked_ancestor"} {
		t.Run(kind, func(t *testing.T) {
			parent := t.TempDir()
			base := filepath.Join(parent, "original")
			iid, id, did := core.ID(), core.ID(), core.ID()
			dir := filepath.Join(base, iid)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			old := mariadbBackupsRoot
			mariadbBackupsRoot = base
			t.Cleanup(func() { mariadbBackupsRoot = old })
			payload := []byte("SELECT 'unclaimed private archive';\n")
			sql := filepath.Join(dir, id+".sql")
			meta := filepath.Join(dir, id+".json")
			if err := os.WriteFile(sql, payload, 0600); err != nil {
				t.Fatal(err)
			}
			tracked := map[string][]byte{sql: payload}
			if kind != "missing_metadata" {
				raw := []byte("not valid JSON\n")
				if err := os.WriteFile(meta, raw, 0600); err != nil {
					t.Fatal(err)
				}
				tracked[meta] = raw
			}
			switch kind {
			case "linked_metadata", "linked_sql":
				name := meta
				if kind == "linked_sql" {
					name = sql
				}
				original := name + ".original"
				if err := os.Rename(name, original); err != nil {
					t.Fatal(err)
				}
				tracked[original] = tracked[name]
				delete(tracked, name)
				if err := os.Symlink(filepath.Base(original), name); err != nil {
					t.Fatal(err)
				}
			case "linked_instance":
				if err := os.Rename(dir, dir+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(iid+".original", dir); err != nil {
					t.Fatal(err)
				}
				moved := map[string][]byte{}
				for n, b := range tracked {
					moved[filepath.Join(dir+".original", filepath.Base(n))] = b
				}
				tracked = moved
			case "linked_ancestor":
				if err := os.Symlink("original", filepath.Join(parent, "alias")); err != nil {
					t.Fatal(err)
				}
				mariadbBackupsRoot = filepath.Join(parent, "alias")
			}
			identities := map[string]os.FileInfo{}
			for n := range tracked {
				st, err := os.Lstat(n)
				if err != nil {
					t.Fatal(err)
				}
				identities[n] = st
			}
			instance := core.MariaDBInstance{ID: iid, Name: "retry probe", ReleaseID: "mariadb-11.4.13", Port: 13887, MemoryMB: 128}
			manifest := mariaDBDatabaseManifest{Database: core.MariaDBDatabase{ID: did, InstanceID: iid, Name: "retry_probe", Username: "mdb_0123456789abcdef0123", CreatedAt: core.Now()}}
			if _, err := createMariaDBBackupFor(context.Background(), manifest, instance, id); err == nil {
				t.Fatal("unverified artifacts accepted")
			}
			for n, b := range tracked {
				got, err := os.ReadFile(n)
				st, se := os.Lstat(n)
				if err != nil || se != nil || string(got) != string(b) || !os.SameFile(st, identities[n]) || st.Mode().Perm() != 0600 {
					t.Errorf("retry changed unverified artifact %s: %v %v", filepath.Base(n), err, se)
				}
			}
			for _, name := range []string{sql, meta} {
				if info, err := os.Lstat(name); err == nil && info.Mode()&os.ModeSymlink != 0 { // unchanged link target checked above
					target, err := os.Readlink(name)
					if err != nil || target != filepath.Base(name)+".original" {
						t.Fatal("contained link changed")
					}
				}
			}
		})
	}
}
