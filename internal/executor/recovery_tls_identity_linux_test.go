//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryMariaDBTLSRetainsAuthenticatedIdentity(t *testing.T) {
	cfg, id := mariaDBTLSFixture(t)
	source, err := newMariaDBTLSIdentity(id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mariaDBTLSArgsAtIdentity(cfg, id, 0, true, source); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg, mariaDBTLSFile)
	first, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	if !bytes.Equal(source, first) {
		t.Fatal("source identity regenerated")
	}
	if _, err = mariaDBTLSArgsAtIdentity(cfg, id, 0, false, source); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	ast, _ := os.Stat(path)
	if !bytes.Equal(source, after) || !os.SameFile(st, ast) {
		t.Fatal("completed verification replaced source identity")
	}
}

func TestRecoveryMariaDBTLSRejectsConflictWithoutMutation(t *testing.T) {
	for _, kind := range []string{"other_existing_key", "invalid_source", "readonly_missing", "administrator_config"} {
		t.Run(kind, func(t *testing.T) {
			cfg, id := mariaDBTLSFixture(t)
			source, _ := newMariaDBTLSIdentity(id, time.Now())
			create := true
			switch kind {
			case "other_existing_key":
				if _, err := mariaDBTLSArgsAt(cfg, id, 0); err != nil {
					t.Fatal(err)
				}
			case "invalid_source":
				source = []byte("untrusted private identity")
			case "readonly_missing":
				create = false
			case "administrator_config":
				os.WriteFile(filepath.Join(cfg, "my.cnf"), []byte("[mariadbd]\nssl-cert=/administrator.pem\n"), 0640)
			}
			path := filepath.Join(cfg, mariaDBTLSFile)
			before, bErr := os.ReadFile(path)
			st, _ := os.Stat(path)
			if _, err := mariaDBTLSArgsAtIdentity(cfg, id, 0, create, source); err == nil {
				t.Fatal("conflicting identity adopted")
			}
			after, aErr := os.ReadFile(path)
			ast, _ := os.Stat(path)
			if !bytes.Equal(before, after) || (bErr == nil) != (aErr == nil) || (st != nil && !os.SameFile(st, ast)) {
				t.Fatal("refusal overwrote existing identity")
			}
		})
	}
}

func TestRecoveryMariaDBPlanAuthenticatesTLSIdentity(t *testing.T) {
	v, m := recoveryMariaDBPlanFixture(t)
	id := "11111111111111111111111111111111"
	name := "etc/panel/mariadb/" + id + "/" + mariaDBTLSFile
	raw, _ := newMariaDBTLSIdentity(id, time.Now())
	v.files[name] = raw
	v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: name, Mode: 0640})
	p, err := buildRecoveryMariaDBPlan(v, m)
	if err != nil || !bytes.Equal(p.TLSIdentities[id], raw) {
		t.Fatal("authenticated source key absent", err)
	}
	for _, kind := range []string{"mode", "instance", "corrupt"} {
		t.Run(kind, func(t *testing.T) {
			copyV := v
			copyV.files = map[string][]byte{}
			for k, b := range v.files {
				copyV.files[k] = b
			}
			copyV.manifest.Entries = append([]systemBackupEntry(nil), v.manifest.Entries...)
			switch kind {
			case "mode":
				copyV.manifest.Entries[len(copyV.manifest.Entries)-1].Mode = 0644
			case "instance":
				copyV.files[name], _ = newMariaDBTLSIdentity("22222222222222222222222222222222", time.Now())
			case "corrupt":
				copyV.files[name] = []byte("corrupt certificate")
			}
			if _, err := buildRecoveryMariaDBPlan(copyV, m); err == nil {
				t.Fatal("untrusted snapshot TLS accepted")
			}
		})
	}
}
