//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMySQLRestorePlanActualCurrentTargetDrift(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_RESTORE_CONDITIONS_QA") != "m401-owned-drift-v1" {
		t.Skip("explicit original-plan drift check required")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	const base = q + "/m401-current-conditions-v1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original drift producer already exists; do not replay")
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	var previous struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Plan    mysqlRestoreRehearsalPlan `json:"plan"`
			PlanSHA string                    `json:"original_plan_SHA256"`
			Claim   struct {
				User string `json:"definer_user"`
			} `json:"source_claim"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m401-explicit-legacy-v1-result.json")
	if e != nil || json.Unmarshal(raw, &previous) != nil || !previous.Passed || len(previous.Cases) != 3 {
		t.Fatal("original successful legacy plans absent", e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 140*time.Second)
	defer cancel()
	report := map[string]any{"started_at": core.Now(), "source_only": true, "no_rehearsal_repeated": true, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(base+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	for i, original := range previous.Cases {
		if !t.Run(original.Plan.Operation.Server.ReleaseID+"-"+original.Plan.Operation.Backup.ID[:8], func(t *testing.T) {
			p := original.Plan
			s, db := p.Operation.Server, p.Operation.Database
			part := s.ReleaseID
			if i == 2 {
				part = "complex"
			}
			plans := q + "/m401-explicit-legacy-v1/" + part + "/plans"
			bound, e := readRestoreRehearsalPlanAt(plans, p.Operation.JobID)
			if e != nil || bound.Binding != p.Binding {
				t.Fatal("original bound plan changed", e)
			}
			planPath := filepath.Join(plans, p.Operation.JobID+".json")
			before, e := os.ReadFile(planPath)
			if e != nil || core.Hash(string(before)) != original.PlanSHA {
				t.Fatal("original persisted plan image changed", e)
			}
			item := map[string]any{"job_id": p.Operation.JobID, "attempt_id": p.Request.AttemptID, "original_plan_SHA256": original.PlanSHA}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			owner, late := core.ID(), "m401check_"+core.ID()[:16]
			createdDB, createdUser, createdLate := false, false, false
			if e = writeJSON(base+"/"+p.Operation.JobID+"-claim.json", map[string]any{"database": db, "owner_marker": owner, "definer_user": original.Claim.User, "late_user": late, "phase": "before_create"}); e != nil {
				t.Fatal(e)
			}
			query := func(sql string) string {
				t.Helper()
				got, e := mysqlQuery(ctx, s, sql)
				if e != nil {
					t.Fatal(e)
				}
				return got
			}
			defer func() {
				clean, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if createdDB {
					_, e := mysqlQuery(clean, s, "DROP DATABASE `"+db.Name+"`;\n")
					item["owned_database_dropped"] = e == nil
					if e != nil {
						t.Error(e)
					}
				}
				for _, u := range []struct {
					name    string
					created bool
				}{{original.Claim.User, createdUser}, {late, createdLate}} {
					if u.created {
						_, e := mysqlQuery(clean, s, "DROP USER '"+u.name+"'@'localhost';\n")
						if e != nil {
							t.Error(e)
						}
					}
				}
				after, e := os.ReadFile(planPath)
				item["original_plan_unchanged"] = e == nil && string(before) == string(after)
				if item["original_plan_unchanged"] != true {
					t.Error("drift check rewrote original plan", e)
				}
				persist()
			}()
			if query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n") != "0" {
				t.Fatal("original QA schema name already exists")
			}
			for _, u := range []string{original.Claim.User, late} {
				if u != "" && query("SELECT COUNT(*) FROM mysql.user WHERE BINARY User=BINARY "+mysqlUTF8Literal(u)+" AND Host='localhost';\n") != "0" {
					t.Fatal("QA account exists")
				}
			}
			query("CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n")
			createdDB = true
			query("CREATE TABLE `" + db.Name + "`.owner_sentinel(token CHAR(32));INSERT INTO `" + db.Name + "`.owner_sentinel VALUES('" + owner + "');\n")
			if original.Claim.User != "" {
				query("CREATE USER '" + original.Claim.User + "'@'localhost' ACCOUNT LOCK;\n")
				createdUser = true
			}
			if e = verifyRestoreRehearsalCurrentTarget(ctx, bound); e != nil {
				t.Fatal("unchanged current conditions refused", e)
			}
			query("ALTER DATABASE `" + db.Name + "` CHARACTER SET latin1 COLLATE latin1_swedish_ci;\n")
			if e = verifyRestoreRehearsalCurrentTarget(ctx, bound); e == nil {
				t.Fatal("changed target defaults accepted for cutover")
			}
			item["changed_default_charset_rejected"] = true
			query("ALTER DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE USER '" + late + "'@'localhost' ACCOUNT LOCK;\n")
			createdLate = true
			if e = verifyRestoreRehearsalCurrentTarget(ctx, bound); e == nil {
				t.Fatal("changed target account names accepted for cutover")
			}
			item["changed_account_names_rejected"] = true
			query("DROP USER '" + late + "'@'localhost';\n")
			createdLate = false
			if e = verifyRestoreRehearsalCurrentTarget(ctx, bound); e != nil {
				t.Fatal("original current conditions could not be re-observed", e)
			}
			if query("SELECT token FROM `"+db.Name+"`.owner_sentinel;\n") != owner {
				t.Fatal("read-only drift check changed target data")
			}
			item["original_conditions_reobserved"] = true
			item["target_data_unchanged"] = true
			persist()
		}) {
			return
		}
	}
}
