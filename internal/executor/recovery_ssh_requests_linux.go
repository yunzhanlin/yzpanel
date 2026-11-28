//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
)

// New requests and observations may advance after Core starts. Original intent
// bindings and terminal observations must never disappear or be rewritten.
func verifyRecoverySSHRequests(ctx context.Context, want, got *sql.DB) error {
	var present int
	if err := want.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='security_ssh_requests'`).Scan(&present); err != nil || present == 0 {
		return err
	}
	rows, err := want.QueryContext(ctx, `SELECT id,actor,username,source_revision,settings_json,created_at,observed_json FROM security_ssh_requests ORDER BY id LIMIT 1001`)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		if count > 1000 {
			return errors.New("SSH request history exceeds verification bound")
		}
		var before, after [7]string
		if err := rows.Scan(&before[0], &before[1], &before[2], &before[3], &before[4], &before[5], &before[6]); err != nil {
			return err
		}
		if err := got.QueryRowContext(ctx, `SELECT id,actor,username,source_revision,settings_json,created_at,observed_json FROM security_ssh_requests WHERE id=?`, before[0]).Scan(&after[0], &after[1], &after[2], &after[3], &after[4], &after[5], &after[6]); err != nil {
			return errors.New("original SSH request missing after recovery")
		}
		if !reflect.DeepEqual(before[:6], after[:6]) {
			return errors.New("original SSH request binding changed after recovery")
		}
		var oldPhases, newPhases []string
		if json.Unmarshal([]byte(before[6]), &oldPhases) != nil || json.Unmarshal([]byte(after[6]), &newPhases) != nil || len(oldPhases) > 10 || len(newPhases) > 10 {
			return errors.New("SSH observation history is invalid")
		}
		allowed := []string{"prepared", "applying", "pending_login", "committing", "committed", "rolling_back", "rolled_back", "needs_attention", "commit_requested", "rollback_requested"}
		for _, phases := range [][]string{oldPhases, newPhases} {
			seen := map[string]bool{}
			for _, phase := range phases {
				if !slices.Contains(allowed, phase) || seen[phase] {
					return errors.New("unknown or duplicated SSH observation")
				}
				seen[phase] = true
			}
			if seen["committed"] && seen["rolled_back"] {
				return errors.New("contradictory SSH decisions")
			}
		}
		for _, phase := range oldPhases {
			if !slices.Contains(newPhases, phase) {
				return errors.New("original SSH observation disappeared after recovery")
			}
		}
	}
	return rows.Err()
}
