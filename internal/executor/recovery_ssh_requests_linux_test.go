//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func sshRecoveryDBFixture(t *testing.T, version int) ([]byte, string) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "source.db")
	s, err := core.OpenStore(source)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryScheduleV60Fixture(t, s.DB)
	if version == 59 {
		if _, err = s.DB.Exec(`DROP TABLE security_ssh_requests;DELETE FROM schema_migrations WHERE version=60`); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err = s.DB.Exec(`INSERT INTO security_ssh_requests VALUES('original','owner','admin',?,'{"ports":[22]}','["pending_login","committed"]','2026-10-24T00:00:00Z')`, strings.Repeat("a", 64)); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.db")
	if err = os.WriteFile(live, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := core.OpenStore(live)
	if err != nil {
		t.Fatal(err)
	}
	store.DB.Close()
	return raw, live
}
func TestRecoveryCoreSSHRequestsAcceptKnownMigrationAndNewOperationalRequests(t *testing.T) {
	for _, version := range []int{59, 60} {
		t.Run(string(rune('A'+version-59)), func(t *testing.T) {
			source, path := sshRecoveryDBFixture(t, version)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(`INSERT INTO security_ssh_requests VALUES('new-request','owner','admin',?,'{"ports":[2222]}','["pending_login"]','2026-10-24T00:00:00Z')`, strings.Repeat("b", 64)); err != nil {
				t.Fatal(err)
			}
			db.Close()
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			before := bytes.Clone(live)
			for range 2 {
				if err := verifyRecoveryCoreDatabase(context.Background(), source, live); err != nil {
					t.Fatal("known additive migration rejected", err)
				}
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("verification rewrote live state")
			}
		})
	}
}
func TestRecoveryCoreSSHRequestsRejectChangedBindingsLostDecisionsAndForeignSchema(t *testing.T) {
	cases := map[string]string{
		"actor":                  `UPDATE security_ssh_requests SET actor='other' WHERE id='original'`,
		"settings":               `UPDATE security_ssh_requests SET settings_json='{"ports":[2200]}' WHERE id='original'`,
		"revision":               `UPDATE security_ssh_requests SET source_revision='bad' WHERE id='original'`,
		"removed":                `DELETE FROM security_ssh_requests WHERE id='original'`,
		"lost-decision":          `UPDATE security_ssh_requests SET observed_json='["pending_login"]' WHERE id='original'`,
		"unknown-observation":    `UPDATE security_ssh_requests SET observed_json='["pending_login","committed","arbitrary"]' WHERE id='original'`,
		"contradictory-decision": `UPDATE security_ssh_requests SET observed_json='["pending_login","committed","rolled_back"]' WHERE id='original'`,
		"foreign-schema":         `ALTER TABLE security_ssh_requests ADD COLUMN extra TEXT`,
		// Schema63 now records backup provenance. Exercise a truly unknown
		// version rather than failing fixture setup on its existing receipt.
		"unknown-migration": `INSERT INTO schema_migrations VALUES(69,strftime('%Y-%m-%dT%H:%M:%SZ','now'))`,
	}
	for name, statement := range cases {
		t.Run(name, func(t *testing.T) {
			source, path := sshRecoveryDBFixture(t, 60)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(statement); err != nil {
				t.Fatal(err)
			}
			db.Close()
			live, _ := os.ReadFile(path)
			if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err == nil {
				t.Fatal("changed SSH state accepted", name)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(live, after) {
				t.Fatal("failed verifier rewrote evidence")
			}
		})
	}
}
