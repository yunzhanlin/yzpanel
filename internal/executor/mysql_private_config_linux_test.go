//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mysqlPrivateFixture(t *testing.T) (*os.File, string, string, core.Database) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	base := privateFixtureDir(t)
	id, server := core.ID(), core.ID()
	d := core.Database{ID: id, ServerID: server, Name: "m210_probe", Username: "db_" + id[:20], Status: "ready", CreatedAt: core.Now()}
	cfg := filepath.Join(base, server)
	dir := filepath.Join(cfg, "databases")
	if e := os.Mkdir(cfg, 0750); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(d)
	if e := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	return root, cfg, dir, d
}

func TestMySQLPrivateDatabaseReadBoundaries(t *testing.T) {
	for _, kind := range []string{"normal", "service_group", "instance_link", "database_dir_link", "manifest_link", "hardlink", "public_file", "public_database_dir", "writable_instance", "wrong_owner", "oversized", "unknown_field", "trailing_json", "wrong_id", "wrong_server", "wrong_username", "negative_revision", "invalid_job"} {
		t.Run(kind, func(t *testing.T) {
			root, cfg, dir, d := mysqlPrivateFixture(t)
			file := filepath.Join(dir, d.ID+".json")
			check := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "service_group":
				check(os.Chown(cfg, 0, 1234))
				check(os.Chown(dir, 0, 1234))
			case "instance_link":
				check(os.Rename(cfg, cfg+"-held"))
				check(os.Symlink(cfg+"-held", cfg))
			case "database_dir_link":
				check(os.Rename(dir, dir+"-held"))
				check(os.Symlink(dir+"-held", dir))
			case "manifest_link":
				check(os.Rename(file, file+"-held"))
				check(os.Symlink(file+"-held", file))
			case "hardlink":
				check(os.Link(file, file+"-alias"))
			case "public_file":
				check(os.Chmod(file, 0644))
			case "public_database_dir":
				check(os.Chmod(dir, 0750))
			case "writable_instance":
				check(os.Chmod(cfg, 0770))
			case "wrong_owner":
				check(os.Chown(file, 1234, 1234))
			case "oversized":
				check(os.WriteFile(file, []byte(strings.Repeat("x", 32769)), 0600))
			default:
				changed := d
				switch kind {
				case "wrong_id":
					changed.ID = core.ID()
				case "wrong_server":
					changed.ServerID = core.ID()
				case "wrong_username":
					changed.Username = "db_" + strings.Repeat("d", 20)
				case "negative_revision":
					changed.Revision = -1
				case "invalid_job":
					changed.LastJobID = "invalid"
				}
				raw, _ := json.Marshal(changed)
				if kind == "trailing_json" {
					raw = append(raw, []byte("\n{}")...)
				}
				if kind == "unknown_field" {
					raw = append(raw[:len(raw)-1], []byte(",\"unexpected\":true}")...)
				}
				check(os.WriteFile(file, raw, 0600))
			}
			got, e := readOwnedDatabaseAt(root, d.ServerID, d.ID)
			valid := kind == "normal" || kind == "service_group"
			if (e == nil) != valid || valid && got != d {
				t.Fatalf("boundary %s accepted=%v", kind, e == nil)
			}
		})
	}
}

func TestMySQLPrivateCredentialsAndCreation(t *testing.T) {
	for _, kind := range []string{"existing", "new", "bad_password", "wrong_user", "unknown_field", "trailing_json", "public_file", "hardlink", "symlink", "empty", "oversized", "bad_filename", "public_parent", "wrong_owner", "held_directory"} {
		t.Run(kind, func(t *testing.T) {
			root, _, dir, d := mysqlPrivateFixture(t)
			_ = root
			name := d.ID + ".credential.json"
			file := filepath.Join(dir, name)
			c := mysqlCredential{Username: d.Username, Password: strings.Repeat("c", 64)}
			check := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			if kind == "bad_password" {
				c.Password = strings.Repeat("z", 64)
			}
			if kind == "wrong_user" {
				c.Username = "root"
			}
			raw, _ := json.Marshal(c)
			if kind == "unknown_field" {
				raw = append(raw[:len(raw)-1], []byte(",\"extra\":true}")...)
			}
			if kind == "trailing_json" {
				raw = append(raw, []byte("{}")...)
			}
			if kind == "empty" {
				raw = nil
			}
			if kind == "oversized" {
				raw = []byte(strings.Repeat("x", 4097))
			}
			if kind != "new" {
				check(os.WriteFile(file, raw, 0600))
			}
			switch kind {
			case "public_file":
				check(os.Chmod(file, 0644))
			case "hardlink":
				check(os.Link(file, file+"-alias"))
			case "symlink":
				check(os.Rename(file, file+"-held"))
				check(os.Symlink(file+"-held", file))
			case "wrong_owner":
				check(os.Chown(file, 1234, 1234))
			case "public_parent":
				check(os.Chmod(dir, 0750))
			case "bad_filename":
				name = "../root.json"
			}
			fd, e := os.Open(dir)
			check(e)
			defer fd.Close()
			if kind == "held_directory" {
				check(os.Rename(dir, dir+"-held"))
				check(os.Mkdir(dir, 0700))
				check(os.WriteFile(filepath.Join(dir, name), []byte("untrusted replacement"), 0600))
			}
			got, e := ensureMySQLCredentialAt(fd, name, d.Username)
			valid := kind == "existing" || kind == "new" || kind == "held_directory"
			if (e == nil) != valid {
				t.Fatalf("credential %s accepted=%v", kind, e == nil)
			}
			if valid {
				if !validMySQLCredential(got, d.Username) {
					t.Fatal("invalid returned credential")
				}
				if kind != "new" && got != c {
					t.Fatal("existing credential replaced")
				}
				again, e := ensureMySQLCredentialAt(fd, name, d.Username)
				if e != nil || again != got {
					t.Fatal("credential is not stable")
				}
			}
		})
	}
}

func TestMySQLPrivateAccountDirectories(t *testing.T) {
	for _, kind := range []string{"normal", "service_group", "public_accounts", "public_account", "linked_accounts", "linked_account", "public_manifest", "trailing_manifest"} {
		t.Run(kind, func(t *testing.T) {
			root, cfg, _, d := mysqlPrivateFixture(t)
			id, job := core.ID(), core.ID()
			accounts, dir := filepath.Join(cfg, "accounts"), filepath.Join(cfg, "accounts", id)
			check := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			check(os.Mkdir(accounts, 0700))
			check(os.Mkdir(dir, 0700))
			m := mysqlAccountManifest{Account: core.DatabaseAccount{ID: id, ServerID: d.ServerID, Name: "M210 reader", Username: "app_" + id[:20], Role: "readonly", DatabaseIDs: []string{d.ID}, Enabled: true, Status: "ready", Revision: 1}, LastJobID: job, CredentialRef: "pending-" + job + ".json"}
			raw, _ := json.Marshal(m)
			if kind == "trailing_manifest" {
				raw = append(raw, []byte("{}")...)
			}
			check(os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600))
			switch kind {
			case "service_group":
				check(os.Chown(cfg, 0, 1234))
			case "public_accounts":
				check(os.Chmod(accounts, 0750))
			case "public_account":
				check(os.Chmod(dir, 0750))
			case "linked_accounts":
				check(os.Rename(accounts, accounts+"-held"))
				check(os.Symlink(accounts+"-held", accounts))
			case "linked_account":
				check(os.Rename(dir, dir+"-held"))
				check(os.Symlink(dir+"-held", dir))
			case "public_manifest":
				check(os.Chmod(filepath.Join(dir, "manifest.json"), 0644))
			}
			fd, e := openMySQLAccountConfigAt(root, d.ServerID, id)
			if e == nil {
				defer fd.Close()
				_, e = readMySQLAccountAt(fd, d.ServerID, id)
			}
			if (e == nil) != (kind == "normal" || kind == "service_group") {
				t.Fatalf("account %s accepted=%v", kind, e == nil)
			}
		})
	}
}
