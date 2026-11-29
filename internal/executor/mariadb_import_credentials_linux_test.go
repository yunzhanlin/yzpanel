//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func mariaDBCredentialFixture() mariaDBDatabaseManifest {
	id := strings.Repeat("a", 32)
	return mariaDBDatabaseManifest{Database: core.MariaDBDatabase{ID: id, InstanceID: strings.Repeat("b", 32), Name: "m209_probe", Username: "mdb_" + id[:20], CreatedAt: core.Now()}, Password: strings.Repeat("c", 64)}
}
func TestMariaDBCredentialReadBoundaries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	for _, kind := range []string{"normal", "private_service_group", "linked_instance", "linked_database_dir", "linked_manifest", "hardlinked_manifest", "public_manifest", "public_database_dir", "writable_instance", "wrong_owner", "oversized", "trailing_json", "bad_password", "wrong_account", "inventory_state_in_credential", "inventory_operation_in_credential"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			m := mariaDBCredentialFixture()
			cfg := filepath.Join(base, m.Database.InstanceID)
			dir := filepath.Join(cfg, "databases")
			file := filepath.Join(dir, m.Database.ID+".json")
			if e := os.Mkdir(cfg, 0750); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(m)
			switch kind {
			case "inventory_state_in_credential":
				m.Database.RecoveryState = "completed"
				raw, _ = json.Marshal(m)
			case "inventory_operation_in_credential":
				m.Database.RecoveryOperationID = strings.Repeat("d", 32)
				raw, _ = json.Marshal(m)
			case "bad_password":
				m.Password = strings.Repeat("z", 64)
				raw, _ = json.Marshal(m)
			case "wrong_account":
				m.Database.Username = "mdb_" + strings.Repeat("d", 20)
				raw, _ = json.Marshal(m)
			case "trailing_json":
				raw = append(raw, []byte("\n{}")...)
			case "oversized":
				raw = []byte(strings.Repeat("x", 17000))
			}
			if e := os.WriteFile(file, raw, 0600); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "private_service_group":
				if e := os.Chown(cfg, 0, 1234); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(dir, 0, 1234); e != nil {
					t.Fatal(e)
				}
			case "linked_instance":
				if e := os.Rename(cfg, cfg+"-held"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(cfg+"-held", cfg); e != nil {
					t.Fatal(e)
				}
			case "linked_database_dir":
				if e := os.Rename(dir, dir+"-held"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(dir+"-held", dir); e != nil {
					t.Fatal(e)
				}
			case "linked_manifest":
				if e := os.Rename(file, file+"-held"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(file+"-held", file); e != nil {
					t.Fatal(e)
				}
			case "hardlinked_manifest":
				if e := os.Link(file, file+"-alias"); e != nil {
					t.Fatal(e)
				}
			case "public_manifest":
				if e := os.Chmod(file, 0644); e != nil {
					t.Fatal(e)
				}
			case "public_database_dir":
				if e := os.Chmod(dir, 0750); e != nil {
					t.Fatal(e)
				}
			case "writable_instance":
				if e := os.Chmod(cfg, 0770); e != nil {
					t.Fatal(e)
				}
			case "wrong_owner":
				if e := os.Chown(file, 1234, 1234); e != nil {
					t.Fatal(e)
				}
			}
			root, e := os.Open(base)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			got, e := readMariaDBDatabaseAt(root, m.Database.InstanceID, m.Database.ID)
			valid := kind == "normal" || kind == "private_service_group"
			if (e == nil) != valid {
				t.Fatalf("credential boundary %s accepted=%v", kind, e == nil)
			}
			if valid && got != m {
				t.Fatal("credential changed")
			}
		})
	}
}
func TestMariaDBCredentialTrustedParents(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	// The production root walk must reject the actual world-writable /tmp,
	// even when this runner normally uses an owned trusted TMPDIR.
	dir, err := os.MkdirTemp("/tmp", "panel-mariadb-untrusted-ancestor-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f, e := openMariaDBCredentialRoot(dir)
	if f != nil {
		f.Close()
	}
	if e == nil {
		t.Fatal("accepted untrusted ancestor")
	}
}
func TestMariaDBImportSealedCredentials(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	m := mariaDBCredentialFixture()
	f, e := newMariaDBImportCredentialFile(m, 13887, 1234, 1234)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	s := st.Sys().(*syscall.Stat_t)
	if s.Uid != 1234 || s.Gid != 1234 || st.Mode().Perm() != 0400 {
		t.Fatal("credentials not owned by restricted client")
	}
	seals, e := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if e != nil || seals != (unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK) {
		t.Fatal("credentials not fully sealed")
	}
	if _, e = f.WriteAt([]byte("x"), 0); !errors.Is(e, syscall.EPERM) {
		t.Fatal("sealed credential was mutable")
	}
	if e = f.Truncate(0); !errors.Is(e, syscall.EPERM) {
		t.Fatal("sealed credential could shrink")
	}
	c := mariaDBImportClient{file: f, executable: "/usr/bin/false", env: []string{"PATH=/usr/bin:/bin"}, database: m.Database.Name, uid: 1234, gid: 1234}
	cmd := c.command(context.Background(), strings.NewReader("SELECT 1;"))
	all := strings.Join(append(cmd.Args, cmd.Env...), "\n")
	if strings.Contains(all, m.Password) || strings.Contains(all, "--user=root") || cmd.Args[1] != "--defaults-file=/proc/self/fd/3" {
		t.Fatal("credentials exposed or default options inherited")
	}
	for _, arg := range []string{"--sandbox", "--binary-mode", "--local-infile=0", "--skip-reconnect"} {
		if !strings.Contains(all, arg) {
			t.Fatal("missing client escape control")
		}
	}
	cred := cmd.SysProcAttr.Credential
	if cred.Uid == 0 || cred.Gid == 0 || len(cred.Groups) != 0 {
		t.Fatal("client retains OS privilege")
	}
	if len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != f {
		t.Fatal("client does not hold sealed credentials")
	}
}
func TestMariaDBUploadAndRollbackClientsSeparated(t *testing.T) {
	dir := t.TempDir()
	source, e := os.CreateTemp(dir, "source")
	if e != nil {
		t.Fatal(e)
	}
	defer source.Close()
	source.WriteString("untrusted SQL")
	safety, e := os.CreateTemp(dir, "safety")
	if e != nil {
		t.Fatal(e)
	}
	defer safety.Close()
	safety.WriteString("verified safety SQL")
	drops, uploads, rollbacks := 0, 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e = replaceMariaDBDataWithRollback(ctx, source, safety, func(context.Context) error { drops++; return nil }, func(c context.Context, r io.Reader) error {
		uploads++
		b, _ := io.ReadAll(r)
		if string(b) != "untrusted SQL" {
			t.Fatal("upload client received safety archive")
		}
		cancel()
		return errors.New("denied outside database")
	}, func(c context.Context, r io.Reader) error {
		rollbacks++
		b, _ := io.ReadAll(r)
		if string(b) != "verified safety SQL" || c.Err() != nil {
			t.Fatal("privileged rollback received upload or cancelled context")
		}
		return nil
	})
	if e == nil || !strings.Contains(e.Error(), "已用安全备份回滚") || drops != 2 || uploads != 1 || rollbacks != 1 {
		t.Fatal("upload client reused for privileged rollback")
	}
}
