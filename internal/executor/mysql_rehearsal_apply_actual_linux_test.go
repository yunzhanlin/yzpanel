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
	"strings"
	"testing"
	"time"
)

// Explicit auxiliary component acceptance. Source archives and original M421
// business state are read only; this does not submit a product restore job.
func TestMySQLRehearsalApplicationActualOriginalArchive(t *testing.T) {
	if os.Getenv("PANEL_M425_PRIVATE_APPLICATION") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 integrated private import acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server       core.DatabaseServer `json:"server"`
			Delivered    core.Database       `json:"delivered"`
			Backup       core.DatabaseBackup `json:"backup"`
			SourceQuery  string              `json:"source_query"`
			SourceResult string              `json:"source_result"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &original) != nil || !original.Passed || len(original.Cases) != 2 {
		t.Fatal("unbound original M421 sources", e)
	}
	root := q + "/m425-private-application-v2"
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal("do not resubmit original producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "normal_dispatch_uses_new_context": false, "new_product_jobs": 0, "new_registered_archives": 0, "original_M421_receipt_SHA256": core.Hash(string(raw)), "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(root+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	for index := 0; index < 3; index++ {
		c := original.Cases[index%2]
		interrupted := index == 2
		label := c.Server.ReleaseID
		if interrupted {
			label += "-interrupted-before-metadata"
		}
		t.Run(label, func(t *testing.T) {
			casebase := root + "/" + label
			if e := os.Mkdir(casebase, 0700); e != nil {
				t.Fatal(e)
			}
			plans := casebase + "/plans"
			registry := casebase + "/rehearsals"
			for _, p := range []string{plans, registry} {
				if e = os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: c.Server, Database: c.Delivered, PreviousDatabase: &c.Delivered, Backup: c.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
			op.Database.Revision++
			op.Database.LastJobID = op.JobID
			item := map[string]any{"operation": op, "interrupted_before_metadata_SQL": interrupted, "passed": false}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			plan, e := prepareRestoreRehearsalPlanWithPrivilegesAt(ctx, plans, mysqlBackups, op, false)
			if e != nil || plan.Format != 3 {
				t.Fatal("bound format3 plan", e)
			}
			envelope, e := readMySQLRestorePrivilegeEnvelopeAt(plans, op.JobID)
			if e != nil {
				t.Fatal(e)
			}
			execution := envelope.Context
			in := plan.Request
			p, e := planMySQLRehearsal(in)
			if e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(registry, in.AttemptID)
			item["request"] = in
			item["context_binding"] = execution.Binding
			item["source_graph_SHA256"] = execution.GraphSHA256
			defer func() {
				clean, stop := context.WithTimeout(context.Background(), 90*time.Second)
				defer stop()
				if e := stopMySQLRehearsalAt(clean, registry, in); e != nil {
					t.Error("stop original private attempt", e)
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
			checkpointCalls := 0
			checkpoint := func() error {
				checkpointCalls++
				a, e := rehearsalPrivateBytes(dir, "privilege-application.json", 128<<10)
				if e != nil {
					t.Fatal(e)
				}
				var intent mysqlRehearsalPrivilegeApplication
				if json.Unmarshal(a, &intent) != nil || intent.Before != "applying" || intent.After != "" {
					t.Fatal("checkpoint before saved original intent")
				}
				return errors.New("QA explicit interruption before first metadata SQL")
			}
			var rec mysqlRehearsalRecord
			if interrupted {
				rec, e = importMySQLRehearsalModeAt(ctx, registry, mysqlBackups, in, &execution, checkpoint)
			} else {
				rec, e = importMySQLRehearsalWithPrivilegesAt(ctx, registry, mysqlBackups, in, execution)
			}
			if e != nil {
				item["import_error"] = e.Error()
			}
			item["returned_record"] = rec
			persist()
			if !interrupted && e != nil {
				t.Fatal("integrated import returned", e)
			}
			if interrupted && (e == nil || !strings.Contains(e.Error(), "QA explicit interruption")) {
				t.Fatal("import failed before private checkpoint", e)
			}
			budget, be := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "--property=MainPID,ControlGroup,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,PrivateNetwork,DynamicUser,NoNewPrivileges").Output()
			if be != nil || !strings.Contains(string(budget), "MemoryMax=402653184\n") || !strings.Contains(string(budget), "MemorySwapMax=0\n") || !strings.Contains(string(budget), "PrivateNetwork=yes\n") {
				t.Fatal("live native budget", be)
			}
			item["native_live_budget"] = string(budget)
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			application, ae := readMySQLRehearsalPrivilegeApplication(dir, in, execution, rec)
			if ae != nil {
				t.Fatal("original application intent", ae)
			}
			if interrupted {
				if e == nil || !strings.Contains(e.Error(), "QA explicit interruption") || checkpointCalls != 1 || rec.Phase != "importing" || application.Before != "applying" || application.After != "" {
					t.Fatal("partial attempt reset", e, checkpointCalls)
				}
				if n, e := query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=" + mysqlUTF8Literal(in.Database.Name) + ";"); e != nil || n != "0" {
					t.Fatal("archive SQL executed before interruption", n, e)
				}
				if _, _, e := mysqlRehearsalPrivateInventory(in, execution, query, true); e != nil {
					t.Fatal("metadata SQL executed before checkpoint", e)
				}
				oldRecord, _ := os.ReadFile(filepath.Join(dir, "record.json"))
				oldApplication, _ := os.ReadFile(filepath.Join(dir, "privilege-application.json"))
				oldProps, e := mysqlRehearsalProperties(ctx, p)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = importMySQLRehearsalWithPrivilegesAt(ctx, registry, mysqlBackups, in, execution); e == nil {
					t.Fatal("interrupted original SQL silently replayed")
				}
				newRecord, _ := os.ReadFile(filepath.Join(dir, "record.json"))
				newApplication, _ := os.ReadFile(filepath.Join(dir, "privilege-application.json"))
				newProps, e := mysqlRehearsalProperties(ctx, p)
				if e != nil || string(oldRecord) != string(newRecord) || string(oldApplication) != string(newApplication) || oldProps["MainPID"] != newProps["MainPID"] || oldProps["InvocationID"] != newProps["InvocationID"] {
					t.Fatal("partial record/native instance changed", e)
				}
				item["original_phase_retained"] = true
				item["no_SQL_replay"] = true
				item["record"] = rec
				item["application"] = application
				item["passed"] = true
				persist()
				return
			}
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || application.Before != "applied" || application.After != "applied" {
				t.Fatal("integrated original archive/graph import", e)
			}
			if got, e := query("USE `" + in.Database.Name + "`;" + c.SourceQuery); e != nil || got != c.SourceResult {
				t.Fatal("actual definer/default-role execution differs", e, got)
			}
			if _, e := query("USE `" + in.Database.Name + "`;CALL denied_write();"); e == nil || !strings.Contains(e.Error(), "MySQL 1142") {
				t.Fatal("inactive write role incorrectly activated", e)
			}
			if got, e := query("SELECT COUNT(*) FROM `" + in.Database.Name + "`.base_rows;SELECT COUNT(*) FROM `" + in.Database.Name + "`.base_rows WHERE id=99;"); e != nil || got != "2\n0" {
				t.Fatal("original data changed", got, e)
			}
			oldRecord, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			oldApplication, _ := os.ReadFile(filepath.Join(dir, "privilege-application.json"))
			resumed, e := importMySQLRehearsalWithPrivilegesAt(ctx, registry, mysqlBackups, in, execution)
			if e != nil || resumed.PID != rec.PID || resumed.InvocationID != rec.InvocationID || resumed.Validation == nil || *resumed.Validation != *rec.Validation {
				t.Fatal("validated original repeated/replaced", e)
			}
			newRecord, _ := os.ReadFile(filepath.Join(dir, "record.json"))
			newApplication, _ := os.ReadFile(filepath.Join(dir, "privilege-application.json"))
			if string(oldRecord) != string(newRecord) || string(oldApplication) != string(newApplication) {
				t.Fatal("validated observation rewrote persistent evidence")
			}
			item["record"] = rec
			item["application"] = application
			item["record_SHA256"] = core.Hash(string(newRecord))
			item["application_SHA256"] = core.Hash(string(newApplication))
			item["actual_definer_read_matches_source"] = true
			item["inactive_role_write_1142"] = true
			item["same_native_PID_and_invocation_on_reobserve"] = true
			item["validated_SQL_not_replayed"] = true
			item["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
