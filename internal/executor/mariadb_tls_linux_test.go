//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mariaDBTLSFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Root TLS ownership boundaries")
	}
	cfg := t.TempDir()
	if err := os.Chmod(cfg, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "my.cnf"), []byte("[mariadbd]\nport=13888\nbind-address=127.0.0.1\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(cfg, "my.cnf"), 0640); err != nil {
		t.Fatal(err)
	}
	return cfg, strings.Repeat("1", 32)
}

func TestMariaDBTLSIdentityPersistsWithoutChangingConfig(t *testing.T) {
	cfg, id := mariaDBTLSFixture(t)
	configBefore, _ := os.ReadFile(filepath.Join(cfg, "my.cnf"))
	args, err := mariaDBTLSArgsAt(cfg, id, 0)
	if err != nil || len(args) != 2 {
		t.Fatal(args, err)
	}
	path := filepath.Join(cfg, mariaDBTLSFile)
	before, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0640 || st.Sys().(*syscall.Stat_t).Uid != 0 || validateMariaDBTLSIdentity(before, id, time.Now()) != nil {
		t.Fatal("new TLS identity invalid")
	}
	if _, err = mariaDBTLSArgsAt(cfg, id, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	ast, _ := os.Stat(path)
	configuration, _ := os.ReadFile(filepath.Join(cfg, "my.cnf"))
	if !bytes.Equal(before, after) || !os.SameFile(st, ast) || !bytes.Equal(configBefore, configuration) {
		t.Fatal("startup replaced TLS identity or administrator config")
	}
}

func TestMariaDBTLSReadOnlyStartupDoesNotPrepareOrLock(t *testing.T) {
	cfg, id := mariaDBTLSFixture(t)
	args, err := mariaDBTLSArgsAtMode(cfg, id, 0, false)
	if err != nil || len(args) != 0 {
		t.Fatal(args, err)
	}
	if _, err := os.Lstat(filepath.Join(cfg, "managed-tls.lock")); !os.IsNotExist(err) {
		t.Fatal("read-only startup attempted preparation")
	}
	if _, err := mariaDBTLSArgsAt(cfg, id, 0); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(cfg, "managed-tls.lock")
	if err := os.Chmod(lock, 0400); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(lock)
	args, err = mariaDBTLSArgsAtMode(cfg, id, 0, false)
	if err != nil || len(args) != 2 {
		t.Fatal("startup requires a writable lock", args, err)
	}
	after, _ := os.Stat(lock)
	if !os.SameFile(st, after) || after.Mode() != st.Mode() {
		t.Fatal("startup altered private preparation lock")
	}
}

func TestMariaDBTLSRefusesUntrustedFilesWithoutReplacement(t *testing.T) {
	for _, kind := range []string{"key_mode", "key_link", "key_hardlink", "key_owner", "key_corruption", "key_oversize", "config_link", "config_mode", "directory_link", "lock_nonempty"} {
		t.Run(kind, func(t *testing.T) {
			cfg, id := mariaDBTLSFixture(t)
			if _, err := mariaDBTLSArgsAt(cfg, id, 0); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(cfg, mariaDBTLSFile)
			switch kind {
			case "key_mode":
				os.Chmod(path, 0644)
			case "key_link":
				os.Rename(path, path+".original")
				os.Symlink(path+".original", path)
			case "key_hardlink":
				os.Link(path, path+".other")
			case "key_owner":
				os.Chown(path, 1, 0)
			case "key_corruption":
				os.WriteFile(path, []byte("untrusted existing private key"), 0640)
			case "key_oversize":
				os.WriteFile(path, bytes.Repeat([]byte("x"), 16385), 0640)
			case "config_link":
				os.Rename(filepath.Join(cfg, "my.cnf"), filepath.Join(cfg, "original.cnf"))
				os.Symlink("original.cnf", filepath.Join(cfg, "my.cnf"))
			case "config_mode":
				os.Chmod(filepath.Join(cfg, "my.cnf"), 0660)
			case "directory_link":
				alias := filepath.Join(t.TempDir(), "alias")
				os.Symlink(cfg, alias)
				cfg = alias
			case "lock_nonempty":
				os.WriteFile(filepath.Join(cfg, "managed-tls.lock"), []byte("foreign lock"), 0600)
			}
			before, _ := os.ReadFile(path)
			st, _ := os.Lstat(path)
			if _, err := mariaDBTLSArgsAt(cfg, id, 0); err == nil {
				t.Fatal("untrusted input accepted")
			}
			after, _ := os.ReadFile(path)
			ast, _ := os.Lstat(path)
			if sha256.Sum256(before) != sha256.Sum256(after) || !os.SameFile(st, ast) {
				t.Fatal("refusal changed existing identity")
			}
		})
	}
}

func TestMariaDBTLSIdentityRejectsWrongInstanceValidityAndFraming(t *testing.T) {
	id := strings.Repeat("1", 32)
	raw, err := newMariaDBTLSIdentity(id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"wrong_instance", "expired", "not_yet_valid", "prefix", "suffix"} {
		t.Run(kind, func(t *testing.T) {
			data, at, owner := append([]byte{}, raw...), time.Now(), id
			switch kind {
			case "wrong_instance":
				owner = strings.Repeat("2", 32)
			case "expired":
				at = at.AddDate(11, 0, 0)
			case "not_yet_valid":
				at = at.Add(-24 * time.Hour)
			case "prefix":
				data = append([]byte("unregistered text\n"), data...)
			case "suffix":
				data = append(data, []byte("unregistered text\n")...)
			}
			if validateMariaDBTLSIdentity(data, owner, at) == nil {
				t.Fatal("invalid identity accepted")
			}
		})
	}
}

func TestMariaDBTLSExplicitAdministratorSettingsWin(t *testing.T) {
	for _, setting := range []string{"ssl-cert=/root/administrator-cert.pem", "ssl_key = /root/administrator-key.pem", "!include /etc/panel/administrator-tls.cnf"} {
		t.Run(setting, func(t *testing.T) {
			cfg, id := mariaDBTLSFixture(t)
			if err := os.WriteFile(filepath.Join(cfg, "my.cnf"), []byte("[mariadbd]\n"+setting+"\n"), 0640); err != nil {
				t.Fatal(err)
			}
			args, err := mariaDBTLSArgsAt(cfg, id, 0)
			if err != nil || len(args) != 0 {
				t.Fatal("administrator settings replaced", args, err)
			}
			if _, err := os.Lstat(filepath.Join(cfg, mariaDBTLSFile)); !os.IsNotExist(err) {
				t.Fatal("unused TLS identity generated")
			}
		})
	}
}
