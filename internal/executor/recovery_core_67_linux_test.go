//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"testing"
)

// A real Core startup migrates an immutable60 snapshot through68. Compare
// private copies only, retaining every original source byte and rejecting
// foreign authority/schema material even when older tables remain identical.
func TestRecoveryKnown67AuthoritySchemaAndRowsRemainExact(t *testing.T) {
	for name, mutation := range map[string]string{
		"independent-receipt-time":    "UPDATE schema_migrations SET applied_at='2000-01-01T00:00:00Z' WHERE version=104",
		"independent-receipt-lost":    "DELETE FROM schema_migrations WHERE version=103",
		"unknown-independent-receipt": "INSERT INTO schema_migrations VALUES(105,'2026-11-29T00:00:00Z')",
		"eab-schema":                  "ALTER TABLE acme_external_bindings ADD COLUMN foreign_authority TEXT",
		"eab-credential":              "INSERT INTO acme_external_bindings VALUES('zerossl',x'0102','2026-11-29T00:00:00Z')",
		"cleanup-schema":              "ALTER TABLE mysql_restore_cleanup ADD COLUMN foreign_authority TEXT",
		"no-work-schema":              "ALTER TABLE mysql_restore_no_work ADD COLUMN foreign_authority TEXT",
		"recovery-schema":             "ALTER TABLE mysql_restore_recovery_requests ADD COLUMN foreign_authority TEXT",
		"context-schema":              "ALTER TABLE schedule_run_contexts ADD COLUMN foreign_authority TEXT",
		"foreign-no-work":             "INSERT INTO mysql_restore_no_work VALUES('foreign-job','foreign-receipt','2026-11-28T00:00:00Z')",
		"recovery-index":              "DROP INDEX one_pending_mysql_restore_recovery",
	} {
		t.Run(name, func(t *testing.T) {
			original, path := sshRecoveryDBFixture(t, 60)
			retained := bytes.Clone(original)
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyRecoveryCoreDatabase(context.Background(), original, live); err != nil {
				t.Fatal("known exact migration refused", err)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(mutation); err != nil {
				db.Close()
				t.Fatal(err)
			}
			db.Close()
			altered, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyRecoveryCoreDatabase(context.Background(), original, altered); err == nil {
				t.Fatal("foreign67 authority or schema accepted")
			}
			if !bytes.Equal(original, retained) {
				t.Fatal("source snapshot altered by comparison")
			}
		})
	}
}
