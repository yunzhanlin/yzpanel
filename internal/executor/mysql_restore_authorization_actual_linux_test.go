//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Uses only the explicitly claimed locked QA roles left by M421. No backup,
// restore job, rehearsal, password/global change or product restart is submitted.
func TestMySQLRestoreAuthorizationActualOwnedRoles(t *testing.T) {
	if os.Getenv("PANEL_M422_OWNED_ROLES") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 role fixture required")
	}
	const q = "/var/lib/panel-m410-qa"
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer        `json:"server"`
			Delivered core.Database              `json:"delivered"`
			Backup    core.DatabaseBackup        `json:"backup"`
			Definer   core.DatabaseBackupDefiner `json:"definer"`
			Leaf      core.DatabaseBackupDefiner `json:"leaf_role"`
			Parent    core.DatabaseBackupDefiner `json:"parent_role"`
			Inactive  core.DatabaseBackupDefiner `json:"inactive_role"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(q + "/m421-controller.json")
	if err != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &original) != nil || !original.Passed || len(original.Cases) != 2 {
		t.Fatal("original M421 receipt does not bind two owned cases", err)
	}
	base := q + "/m422-authorization-plans"
	if err = os.Mkdir(base, 0700); err != nil {
		t.Fatal("do not repeat original producer", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	for _, c := range original.Cases {
		t.Run(c.Server.ReleaseID, func(t *testing.T) {
			if !core.ValidDatabaseServer(c.Server) || c.Delivered.Revision != 2 || (c.Delivered.Name != "m421_roles_80" && c.Delivered.Name != "m421_roles_84") || c.Backup.DatabaseID != c.Delivered.ID {
				t.Fatal("foreign case")
			}
			query := func(sql string) (string, error) {
				return mysqlQuery(ctx, c.Server, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			current, err := readLifecycleDatabase(c.Server, c.Delivered.ID)
			if err != nil || !sameLifecycleDatabase(current, c.Delivered) {
				t.Fatal("actual original revision changed", err)
			}
			for _, name := range []core.DatabaseBackupDefiner{c.Definer, c.Leaf, c.Parent, c.Inactive} {
				lock, err := query("SELECT account_locked FROM mysql.user WHERE " + mysqlDefinerWhere(name) + ";\n")
				if err != nil || lock != "Y" {
					t.Fatal("owned fixture is not locked", err)
				}
			}
			db := c.Delivered
			op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: c.Server, Database: db, PreviousDatabase: &c.Delivered, Backup: c.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
			op.Database.Revision++
			op.Database.LastJobID = op.JobID
			plan, err := prepareRestoreRehearsalPlanAt(ctx, base, mysqlBackups, op, false)
			if err != nil || plan.Format != 2 || plan.CurrentTargetAuthorization == nil || plan.CurrentTargetAuthorization.Nodes != 4 {
				t.Fatalf("original plan: %+v %v", plan, err)
			}
			path := filepath.Join(base, op.JobID+".json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyRestoreRehearsalCurrentTarget(ctx, plan); err != nil {
				t.Fatal("stable original authorization", err)
			}
			mutations := []struct{ name, apply, undo string }{
				{"leaf_global", "GRANT DELETE ON *.* TO " + mysqlAccountNoBackslash(c.Leaf) + ";", "REVOKE DELETE ON *.* FROM " + mysqlAccountNoBackslash(c.Leaf) + ";"},
				{"default_role", "SET DEFAULT ROLE NONE TO " + mysqlAccountNoBackslash(c.Definer) + ";", "SET DEFAULT ROLE " + mysqlAccountNoBackslash(c.Parent) + " TO " + mysqlAccountNoBackslash(c.Definer) + ";"},
				{"nested_role", "GRANT " + mysqlAccountNoBackslash(c.Inactive) + " TO " + mysqlAccountNoBackslash(c.Parent) + ";", "REVOKE " + mysqlAccountNoBackslash(c.Inactive) + " FROM " + mysqlAccountNoBackslash(c.Parent) + ";"},
				{"column_scope", "GRANT UPDATE(label) ON `" + db.Name + "`.base_rows TO " + mysqlAccountNoBackslash(c.Inactive) + ";", "REVOKE UPDATE(label) ON `" + db.Name + "`.base_rows FROM " + mysqlAccountNoBackslash(c.Inactive) + ";"},
			}
			for _, m := range mutations {
				t.Run(m.name, func(t *testing.T) {
					if _, err := query(m.apply); err != nil {
						t.Fatal(err)
					}
					defer func() {
						// Always undo this exact owned grant, including a failed assertion.
						cleanup, stop := context.WithTimeout(context.Background(), 45*time.Second)
						defer stop()
						if _, err := mysqlQuery(cleanup, c.Server, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+m.undo); err != nil {
							t.Error("owned grant cleanup failed", err)
						}
					}()
					if err := verifyRestoreRehearsalCurrentTarget(ctx, plan); err == nil {
						t.Fatal("changed actual authorization accepted")
					}
					again, err := prepareRestoreRehearsalPlanAt(ctx, base, mysqlBackups, op, false)
					if err != nil || again.Binding != plan.Binding || again.Request.AttemptID != plan.Request.AttemptID {
						t.Fatal("original plan refreshed", err)
					}
					after, err := os.ReadFile(path)
					if err != nil || string(before) != string(after) {
						t.Fatal("original plan bytes changed", err)
					}
				})
				if err = verifyRestoreRehearsalCurrentTarget(ctx, plan); err != nil {
					t.Fatal("restored actual authorization rejected", err)
				}
			}
			// Neither the source archive nor the installed database revision is changed.
			current, err = readLifecycleDatabase(c.Server, c.Delivered.ID)
			if err != nil || !sameLifecycleDatabase(current, c.Delivered) {
				t.Fatal("actual target changed", err)
			}
			t.Logf("original private plan %s attempt %s authorization %s; four actual grant drifts refused and exact original context restored", op.JobID, plan.Request.AttemptID, plan.CurrentTargetAuthorization.SHA256)
		})
	}
}
