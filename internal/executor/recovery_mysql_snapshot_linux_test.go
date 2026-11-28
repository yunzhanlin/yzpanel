//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryMySQLTargetSnapshotIncludesCommittedWAL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	writer, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	if _, err = writer.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE sites(id TEXT); INSERT INTO sites VALUES('committed-business-resource');"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		if err = os.Chmod(filepath.Join(dir, name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := os.Stat(path + "-wal")
	if err != nil || st.Size() == 0 {
		t.Fatal("fixture has no committed WAL", err)
	}
	raw, err := readRecoveryTargetSQLite(context.Background(), dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := openRecoverySnapshot(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	var name string
	if err = snapshot.QueryRow("SELECT id FROM sites").Scan(&name); err != nil || name != "committed-business-resource" {
		t.Fatal("committed WAL data ignored", name, err)
	}
	if _, err = snapshot.Exec("DELETE FROM sites"); err == nil {
		t.Fatal("snapshot not read-only")
	}
	var count int
	if err = writer.QueryRow("SELECT count(*) FROM sites").Scan(&count); err != nil || count != 1 {
		t.Fatal("source mutated", count, err)
	}
}

func TestRecoveryMySQLTargetSnapshotDoesNotCreateOrChangeSidecars(t *testing.T) {
	for _, kind := range []string{"closed_wal", "committed_wal", "replay"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "panel.db")
			writer, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			writer.SetMaxOpenConns(1)
			if _, err = writer.Exec("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE proof(value TEXT); INSERT INTO proof VALUES('preserve');"); err != nil {
				t.Fatal(err)
			}
			if kind != "committed_wal" {
				if err = writer.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := map[string][]byte{}
			identities := map[string]os.FileInfo{}
			for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
				file := filepath.Join(dir, name)
				st, e := os.Lstat(file)
				if os.IsNotExist(e) {
					continue
				}
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Chmod(file, 0600); e != nil {
					t.Fatal(e)
				}
				st, e = os.Stat(file)
				if e != nil {
					t.Fatal(e)
				}
				identities[name] = st
				before[name], e = os.ReadFile(file)
				if e != nil {
					t.Fatal(e)
				}
			}
			if len(before["panel.db"]) < 20 || before["panel.db"][18] != 2 {
				t.Fatal("fixture lacks WAL database header")
			}
			repeats := 1
			if kind == "replay" {
				repeats = 3
			}
			for i := 0; i < repeats; i++ {
				raw, e := readRecoveryTargetSQLite(context.Background(), dir, uint32(os.Getuid()))
				if e != nil {
					t.Fatal(e)
				}
				db, e := openRecoverySnapshot(context.Background(), raw)
				if e != nil {
					t.Fatal(e)
				}
				var value string
				e = db.QueryRow("SELECT value FROM proof").Scan(&value)
				db.Close()
				if e != nil || value != "preserve" {
					t.Fatalf("committed data missing: %v", e)
				}
				for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
					file := filepath.Join(dir, name)
					st, e := os.Lstat(file)
					want, existed := before[name]
					if !existed {
						if !os.IsNotExist(e) {
							t.Fatal("validation created live sidecar", name, e)
						}
						continue
					}
					got, readErr := os.ReadFile(file)
					if e != nil || readErr != nil || !os.SameFile(st, identities[name]) || !st.ModTime().Equal(identities[name].ModTime()) || !bytes.Equal(got, want) {
						t.Fatal("validation changed live inode/content", name)
					}
				}
			}
		})
	}
}

func TestRecoveryMySQLTargetSnapshotRefusesLinksAndPermissions(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "public_database", "writable_directory", "wrong_owner"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "panel.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec("CREATE TABLE sites(id TEXT)"); err != nil {
				t.Fatal(err)
			}
			db.Close()
			os.Chmod(path, 0600)
			owner := uint32(os.Getuid())
			switch kind {
			case "symlink":
				os.Rename(path, path+"-original")
				os.Symlink(path+"-original", path)
			case "hardlink":
				os.Link(path, path+"-other")
			case "public_database":
				os.Chmod(path, 0644)
			case "writable_directory":
				os.Chmod(dir, 0777)
			case "wrong_owner":
				owner++
			}
			if _, err = readRecoveryTargetSQLite(context.Background(), dir, owner); err == nil {
				t.Fatal("unsafe target snapshot accepted")
			}
		})
	}
}
