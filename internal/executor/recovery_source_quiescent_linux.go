//go:build linux

package executor

import (
	"context"
	"fmt"
)

// Refuse source-machine queues before changing the new host. Historical queue
// conversion must be authenticated separately rather than run implicitly.
func verifyRecoverySourceQuiescent(ctx context.Context, v verifiedSystemBundle) error {
	db, e := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if e != nil {
		return e
	}
	defer db.Close()
	for _, table := range []string{"jobs", "runtime_jobs", "mysql_jobs", "schedule_runs", "mariadb_backup_jobs", "backup_collections", "recovery_exports", "system_remote_copies", "app_registry_pending"} {
		var exists int
		if e = db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); e != nil {
			return e
		}
		if exists == 0 {
			continue
		}
		query := `SELECT count(*) FROM "` + table + `" WHERE state IN ('queued','running','needs_attention')`
		if table == "app_registry_pending" {
			query = `SELECT count(*) FROM app_registry_pending`
		}
		var n int
		if e = db.QueryRowContext(ctx, query).Scan(&n); e != nil {
			return e
		}
		if n != 0 {
			return fmt.Errorf("source snapshot contains unfinished work in %s; authenticated historical queue conversion is required before applying this original collection", table)
		}
	}
	return nil
}
