//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestMySQLRehearsalAdministratorActualOriginalContext(t *testing.T) {
	if os.Getenv("PANEL_M424_PRIVATE_ADMIN") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 private administrator acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &original) != nil || !original.Passed || len(original.Cases) != 2 {
		t.Fatal("unbound original sources", e)
	}
	root := q + "/m424-private-admin-v3"
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal("do not repeat original producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "normal_dispatch_uses_new_context": false, "new_product_jobs": 0, "new_archives": 0, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(root+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	for _, c := range original.Cases {
		t.Run(c.Server.ReleaseID, func(t *testing.T) {
			casebase := root + "/" + c.Server.ReleaseID
			if e := os.Mkdir(casebase, 0700); e != nil {
				t.Fatal(e)
			}
			op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: c.Server, Database: c.Delivered, PreviousDatabase: &c.Delivered, Backup: c.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
			op.Database.Revision++
			op.Database.LastJobID = op.JobID
			item := map[string]any{"operation": op}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			plans := casebase + "/plans"
			if e := os.Mkdir(plans, 0700); e != nil {
				t.Fatal(e)
			}
			plan, e := prepareRestoreRehearsalPlanWithPrivilegesAt(ctx, plans, mysqlBackups, op, false)
			if e != nil || plan.Format != 3 {
				t.Fatal("prepare original format3", e)
			}
			envelope, e := readMySQLRestorePrivilegeEnvelopeAt(plans, op.JobID)
			if e != nil {
				t.Fatal(e)
			}
			execution := envelope.Context
			planpath := filepath.Join(plans, op.JobID+".json")
			contextpath := filepath.Join(plans, op.JobID+".privileges.json")
			oldplan, _ := os.ReadFile(planpath)
			oldcontext, _ := os.ReadFile(contextpath)
			// This is an explicit private publication-window fixture, not a real kill.
			if e = os.Rename(planpath, planpath+".unpublished-qa"); e != nil {
				t.Fatal(e)
			}
			again, e := prepareRestoreRehearsalPlanWithPrivilegesAt(ctx, plans, mysqlBackups, op, false)
			newplan, _ := os.ReadFile(planpath)
			newcontext, _ := os.ReadFile(contextpath)
			if e != nil || again.Binding != plan.Binding || again.Request.AttemptID != plan.Request.AttemptID || string(oldplan) != string(newplan) || string(oldcontext) != string(newcontext) {
				t.Fatal("original publication regenerated context", e)
			}
			item["request"] = plan.Request
			item["plan_SHA256"] = core.Hash(string(newplan))
			item["envelope_SHA256"] = core.Hash(string(newcontext))
			item["same_attempt_after_missing_small_plan"] = true
			persist()
			registry := casebase + "/rehearsals"
			if e = os.Mkdir(registry, 0700); e != nil {
				t.Fatal(e)
			}
			in := plan.Request
			p, e := planMySQLRehearsal(in)
			if e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(registry, in.AttemptID)
			bootstrapCalls := 0
			drop := c.Server.ReleaseID == "mysql-8.0.46"
			bootstrap := func(sql string) (string, error) {
				bootstrapCalls++
				saved, e := readMySQLRehearsal(dir, in)
				if e != nil || saved.AdministratorPhase != "creating" || saved.AdministratorIntentSHA256 != core.Hash(sql) {
					t.Fatal("bootstrap before original durable intent", e)
				}
				v, e := mysqlRehearsalQuery(ctx, dir, p, false, sql)
				if e != nil {
					return v, e
				}
				if drop {
					return "", errors.New("QA discarded original successful bootstrap response")
				}
				return v, nil
			}
			rec, e := prepareMySQLRehearsalModeAt(ctx, registry, mysqlBackups, in, &execution, nil, bootstrap)
			defer func() {
				clean, stop := context.WithTimeout(context.Background(), 90*time.Second)
				defer stop()
				if e := stopMySQLRehearsalAt(clean, registry, in); e != nil {
					t.Error(e)
					persist()
					return
				}
				cl, e := cleanupMySQLRehearsalAt(clean, registry, in, nil)
				item["cleanup_phase"] = cl.Phase
				item["cleanup_error"] = e != nil
				persist()
				if e != nil {
					t.Error(e)
				}
			}()
			if e != nil || rec.Format != 2 || rec.Phase != "ready" || rec.AdministratorPhase != "ready" || bootstrapCalls != 1 {
				t.Fatal("original private administrator", e, bootstrapCalls)
			}
			if _, e = observeMySQLRehearsal(ctx, p, rec); e != nil {
				t.Fatal("bound native instance", e)
			}
			budget, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "--property=MainPID,ControlGroup,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,PrivateNetwork,DynamicUser,NoNewPrivileges").Output()
			if err != nil {
				t.Fatal(err)
			}
			item["native_live_budget"] = string(budget)
			persist()
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			if name, e := query("SELECT CURRENT_USER();"); e != nil || name != in.Privileges.Administrator+"@localhost" {
				t.Fatal("authenticated client still bootstrap root", e)
			}
			// Change only the private root principal, never the source's root or grants.
			if _, e = query("REVOKE ALL PRIVILEGES,GRANT OPTION FROM 'root'@'localhost';ALTER USER 'root'@'localhost' ACCOUNT LOCK;CREATE DATABASE `m424_private` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE `m424_private`.rows_probe(id INT PRIMARY KEY,label VARCHAR(32));INSERT INTO `m424_private`.rows_probe VALUES(1,'café'),(2,'中😀');CREATE DEFINER='root'@'localhost' SQL SECURITY DEFINER VIEW `m424_private`.root_view AS SELECT id,label FROM `m424_private`.rows_probe;"); e != nil {
				t.Fatal(e)
			}
			if _, e = query("SELECT * FROM `m424_private`.root_view;"); e == nil {
				t.Fatal("private root still privileged")
			}
			if e = verifyMySQLRehearsalAdministrator(in, execution, query); e != nil {
				t.Fatal("controller depended on private root privileges", e)
			}
			if _, e = query("GRANT SELECT ON `m424_private`.* TO 'root'@'localhost';"); e != nil {
				t.Fatal(e)
			}
			if got, e := query("SELECT id,label FROM `m424_private`.root_view ORDER BY id;"); e != nil || got != "1\tcafé\n2\t中😀" {
				t.Fatal("locked builtin definer or UTF8 query", e)
			}
			resumed, e := prepareMySQLRehearsalModeAt(ctx, registry, mysqlBackups, in, &execution, nil, bootstrap)
			if e != nil || resumed.PID != rec.PID || resumed.InvocationID != rec.InvocationID || resumed.AdministratorIntentSHA256 != rec.AdministratorIntentSHA256 || bootstrapCalls != 1 {
				t.Fatal("original administrator/instance replayed", e)
			}
			tampered := execution
			tampered.GraphSHA256 = core.Hash("foreign graph")
			tampered.Binding = mysqlRehearsalPrivilegeBinding(tampered)
			if _, e = prepareMySQLRehearsalWithPrivilegesAt(ctx, registry, mysqlBackups, in, tampered); e == nil {
				t.Fatal("saved context replaced")
			}
			privateContext, e := readMySQLRehearsalPrivilegeContext(dir, in)
			if e != nil || !sameMySQLRehearsalPrivilegeContext(privateContext, execution) {
				t.Fatal("original private context changed", e)
			}
			item["format2_record"] = rec
			item["bootstrap_calls"] = bootstrapCalls
			item["real_bootstrap_reply_discarded"] = drop
			item["new_administrator_bound"] = in.Privileges.Administrator
			item["root_locked_and_restricted_controller_still_works"] = true
			item["private_root_definer_read_works_after_grant"] = true
			item["private_context_not_refreshed"] = true
			item["same_native_PID_and_invocation_on_reobserve"] = true
			item["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
