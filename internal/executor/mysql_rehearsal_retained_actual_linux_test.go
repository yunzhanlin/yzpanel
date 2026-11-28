//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This is an explicit component fixture, not a normal restore retry: original
// immutable private-source observations are bound to fresh QA attempts. Their
// ObservedAt, graph, SQL bytes and provenance are not rewritten or recaptured.
func TestMySQLRehearsalRetainedBuiltinArchivesActual(t *testing.T) {
	if os.Getenv("PANEL_M426_RETAINED_ARCHIVES") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned retained-source component acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	base := q + "/m426-retained-v3"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not repeat producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "new_product_jobs": 0, "normal_dispatch_uses_component": false, "snapshot_fixture_rebind_not_normal_retry": true, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	inputs := []struct{ Release, Mode, Path, SHA, ManagedID string }{
		{"mysql-8.0.46", "root", q + "/m426-builtin-archives/mysql-8-0-46/root-export.json", "2fb0f456b260fc7b4ad0dccd049759126d08d64627af10c0c7d33f8c7ab93f4d", "47b7b8c70cbf7c4480c7b40470e3dc88"},
		{"mysql-8.0.46", "mandatory", q + "/m426-builtin-archives-v2/mysql-8-0-46/mandatory-export.json", "be6aa2aed40eff927c8383c08de5ef6cd3ab928031b95574e629d2b0fefe6ed0", "47b7b8c70cbf7c4480c7b40470e3dc88"},
		{"mysql-8.4.11", "root", q + "/m426-builtin-archives/mysql-8-4-11/root-export.json", "be209f098b14bd06133fa307edba4b1efa15908cc273861c05d3a56444507686", "59d1c92b96528e4d9219521b40466bff"},
		{"mysql-8.4.11", "mandatory", q + "/m426-builtin-archives-v2/mysql-8-4-11/mandatory-export.json", "2ba33f8882cb7d0606691547f26af8b2dc12b18e990b97cbb536f713fa8edd47", "59d1c92b96528e4d9219521b40466bff"},
	}
	for _, v := range inputs {
		t.Run(v.Release+"/"+v.Mode, func(t *testing.T) {
			raw, e := os.ReadFile(v.Path)
			var x builtinNativeExport
			if e != nil || core.Hash(string(raw)) != v.SHA || json.Unmarshal(raw, &x) != nil || verifyMySQLRehearsalPrivilegeReference(x.Request, x.Context) != nil {
				t.Fatal("original source observation changed", e)
			}
			archives := filepath.Dir(v.Path) + "/archives"
			in := x.Request
			in.JobID, in.AttemptID, in.Privileges = core.ID(), core.ID(), nil
			c := x.Context
			c.RequestBinding = mysqlRehearsalPrivilegeRequestBinding(in)
			c.Binding = mysqlRehearsalPrivilegeBinding(c)
			in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
			if e != nil {
				t.Fatal(e)
			}
			label := v.Release + "-" + v.Mode
			casebase := filepath.Join(base, label)
			registry := casebase + "/rehearsals"
			if e = os.Mkdir(casebase, 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.Mkdir(registry, 0700); e != nil {
				t.Fatal(e)
			}
			item := map[string]any{"request": in, "context": c, "mode": v.Mode, "original_export": v.Path, "original_export_SHA256": v.SHA, "original_request": x.Request, "original_context_binding": x.Context.Binding, "source_observed_at": c.SourceAuthorization.ObservedAt, "passed": false}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			defer builtinNativeStop(t, registry, in, item, persist)
			rec, e := prepareMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			item["prepared_record"] = rec
			if e != nil {
				item["prepare_error"] = e.Error()
				persist()
				t.Fatal("attested fresh namespace", e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(registry, in.AttemptID)
			item["native_budget"] = builtinNativeBudget(t, ctx, p)
			mountRaw, e := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", rec.PID))
			if e != nil {
				t.Fatal(e)
			}
			item["native_mountinfo"] = string(mountRaw)
			hostSocket := mysqlSocket(v.ManagedID)
			if stat, e := os.Stat(hostSocket); e != nil || stat.Mode()&os.ModeSocket == 0 {
				t.Fatal("real managed socket missing before isolation proof", e)
			}
			if _, e = os.Lstat(fmt.Sprintf("/proc/%d/root%s", rec.PID, hostSocket)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("existing managed socket visible in rehearsal", e)
			}
			item["real_host_socket_hidden"] = hostSocket
			persist()
			rec, e = importMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			item["record"] = rec
			if e != nil {
				item["import_error"] = e.Error()
			}
			persist()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Image {
				t.Fatal("retained actual archive/image", e, rec.Validation, x.Image)
			}
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			result, e := query(x.Query)
			if e != nil || result != x.Result {
				t.Fatal("original root behavior differs", e, result, x.Result)
			}
			probes := []builtinNativeProbe{}
			for _, probe := range x.Probes {
				if probe.Name == "explicit-current-role" {
					continue
				}
				got, err := query(probe.Query)
				message := ""
				if err != nil {
					message = err.Error()
				}
				probes = append(probes, builtinNativeProbe{Name: probe.Name, Query: probe.Query, Result: got, Error: message})
				item["target_probes"] = probes
				persist()
				if got != probe.Result || message != probe.Error {
					t.Fatal("recorded source diagnostic differs", probe.Name, got, message, probe)
				}
			}
			if n, e := query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=" + mysqlUTF8Literal(x.ExternalDatabase) + ";"); e != nil || n != "0" {
				t.Fatal("fake external objects created", n, e)
			}
			app, e := readMySQLRehearsalPrivilegeApplication(dir, in, c, rec)
			if e != nil || app.Before != "applied" || app.After != "applied" {
				t.Fatal(e)
			}
			item["application"] = app
			item["actual_business"] = result
			item["full_image_matches"] = true
			item["external_objects_absent_no_dummy"] = true
			beforeRecord, _ := os.ReadFile(dir + "/record.json")
			beforeApp, _ := os.ReadFile(dir + "/privilege-application.json")
			again, e := importMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			afterRecord, _ := os.ReadFile(dir + "/record.json")
			afterApp, _ := os.ReadFile(dir + "/privilege-application.json")
			if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID || string(beforeRecord) != string(afterRecord) || string(beforeApp) != string(afterApp) {
				t.Fatal("original instance/SQL replayed", e)
			}
			item["same_original_instance_on_reobserve"] = true
			item["implicit_mandatory_positive_claimed"] = false
			item["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}

func TestMySQLRehearsalOriginalRunResumeActual(t *testing.T) {
	if os.Getenv("PANEL_M426_ORIGINAL_RESUME") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned retained-source component acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	base := q + "/m426-resume-v4"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not repeat producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "new_product_jobs": 0, "normal_dispatch_uses_component": false, "original_v3_snapshot_fixture_not_normal_retry": true, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	originalRaw, e := os.ReadFile(q + "/m426-retained-v3/result.json")
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Request        mysqlRehearsalRequest          `json:"request"`
			Context        mysqlRehearsalPrivilegeContext `json:"context"`
			Prepared       mysqlRehearsalRecord           `json:"prepared_record"`
			Mode           string                         `json:"mode"`
			OriginalExport string                         `json:"original_export"`
			ExportSHA      string                         `json:"original_export_SHA256"`
		} `json:"cases"`
	}
	if e != nil || json.Unmarshal(originalRaw, &original) != nil || original.Passed || len(original.Cases) != 4 {
		t.Fatal("original incomplete attempts missing", e)
	}
	if e = writeJSON(base+"/original-input.json", json.RawMessage(originalRaw)); e != nil {
		t.Fatal(e)
	}
	report["original_v3_result_SHA256"] = core.Hash(string(originalRaw))
	report["same_original_attempts_no_new_IDs"] = true
	persist()
	liveRaw, e := os.ReadFile(q + "/m426-original-live-input-v4.json")
	var live struct {
		AttemptID  string `json:"attempt_id"`
		PID        int    `json:"pid"`
		Invocation string `json:"invocation"`
		StartTime  uint64 `json:"start_time"`
	}
	if e != nil || json.Unmarshal(liveRaw, &live) != nil || live.PID < 2 || live.Invocation == "" {
		t.Fatal("original live proof missing", e)
	}
	inputs := []struct {
		Release, Mode, Path, SHA, ManagedID string
		Request                             mysqlRehearsalRequest
		Context                             mysqlRehearsalPrivilegeContext
		Prepared                            mysqlRehearsalRecord
	}{}
	for _, c := range original.Cases {
		managedID := "47b7b8c70cbf7c4480c7b40470e3dc88"
		if c.Request.Server.ReleaseID == "mysql-8.4.11" {
			managedID = "59d1c92b96528e4d9219521b40466bff"
		}
		inputs = append(inputs, struct {
			Release, Mode, Path, SHA, ManagedID string
			Request                             mysqlRehearsalRequest
			Context                             mysqlRehearsalPrivilegeContext
			Prepared                            mysqlRehearsalRecord
		}{c.Request.Server.ReleaseID, c.Mode, c.OriginalExport, c.ExportSHA, managedID, c.Request, c.Context, c.Prepared})
	}

	for _, v := range inputs {
		t.Run(v.Release+"/"+v.Mode, func(t *testing.T) {
			raw, e := os.ReadFile(v.Path)
			var x builtinNativeExport
			if e != nil || core.Hash(string(raw)) != v.SHA || json.Unmarshal(raw, &x) != nil || verifyMySQLRehearsalPrivilegeReference(x.Request, x.Context) != nil {
				t.Fatal("original source observation changed", e)
			}
			archives := filepath.Dir(v.Path) + "/archives"
			in, c := v.Request, v.Context
			if verifyMySQLRehearsalPrivilegeReference(in, c) != nil || c.GraphSHA256 != x.Context.GraphSHA256 || c.SourceAuthorization.ObservedAt != x.Context.SourceAuthorization.ObservedAt {
				t.Fatal("original context replaced")
			}
			label := v.Release + "-" + v.Mode
			registry := filepath.Join(q, "m426-retained-v3", label, "rehearsals")

			item := map[string]any{"request": in, "context": c, "mode": v.Mode, "original_export": v.Path, "original_export_SHA256": v.SHA, "original_request": x.Request, "original_context_binding": x.Context.Binding, "source_observed_at": c.SourceAuthorization.ObservedAt, "passed": false}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			defer builtinNativeStop(t, registry, in, item, persist)
			rec, e := prepareMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			item["prepared_record"] = rec
			if e != nil {
				item["prepare_error"] = e.Error()
				persist()
				t.Fatal("attested fresh namespace", e)
			}
			if v.Prepared.PID > 1 && (rec.PID != v.Prepared.PID || rec.InvocationID != v.Prepared.InvocationID || rec.StartTime != v.Prepared.StartTime) {
				t.Fatal("original live attempt restarted")
			}
			if in.AttemptID == live.AttemptID {
				if rec.PID != live.PID || rec.InvocationID != live.Invocation || rec.StartTime != live.StartTime {
					t.Fatal("original live handle changed before resume")
				}
				item["same_original_live_PID_proved"] = true
				item["original_live_PID"] = live.PID
			}
			item["original_observed_PID"] = v.Prepared.PID
			item["original_observed_invocation"] = v.Prepared.InvocationID
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(registry, in.AttemptID)
			item["native_budget"] = builtinNativeBudget(t, ctx, p)
			mountRaw, e := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", rec.PID))
			if e != nil {
				t.Fatal(e)
			}
			item["native_mountinfo"] = string(mountRaw)
			hostSocket := mysqlSocket(v.ManagedID)
			if stat, e := os.Stat(hostSocket); e != nil || stat.Mode()&os.ModeSocket == 0 {
				t.Fatal("real managed socket missing before isolation proof", e)
			}
			if _, e = os.Lstat(fmt.Sprintf("/proc/%d/root%s", rec.PID, hostSocket)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("existing managed socket visible in rehearsal", e)
			}
			item["real_host_socket_hidden"] = hostSocket
			persist()
			rec, e = importMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			item["record"] = rec
			if e != nil {
				item["import_error"] = e.Error()
			}
			persist()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Image {
				t.Fatal("retained actual archive/image", e, rec.Validation, x.Image)
			}
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			result, e := query(x.Query)
			if e != nil || result != x.Result {
				t.Fatal("original root behavior differs", e, result, x.Result)
			}
			probes := []builtinNativeProbe{}
			for _, probe := range x.Probes {
				if probe.Name == "explicit-current-role" {
					continue
				}
				got, err := query(probe.Query)
				message := ""
				if err != nil {
					message = err.Error()
				}
				probes = append(probes, builtinNativeProbe{Name: probe.Name, Query: probe.Query, Result: got, Error: message})
				item["target_probes"] = probes
				persist()
				if got != probe.Result || message != probe.Error {
					t.Fatal("recorded source diagnostic differs", probe.Name, got, message, probe)
				}
			}
			if n, e := query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=" + mysqlUTF8Literal(x.ExternalDatabase) + ";"); e != nil || n != "0" {
				t.Fatal("fake external objects created", n, e)
			}
			app, e := readMySQLRehearsalPrivilegeApplication(dir, in, c, rec)
			if e != nil || app.Before != "applied" || app.After != "applied" {
				t.Fatal(e)
			}
			item["application"] = app
			item["actual_business"] = result
			item["full_image_matches"] = true
			item["external_objects_absent_no_dummy"] = true
			beforeRecord, _ := os.ReadFile(dir + "/record.json")
			beforeApp, _ := os.ReadFile(dir + "/privilege-application.json")
			again, e := importMySQLRehearsalWithPrivilegesAt(ctx, registry, archives, in, c)
			afterRecord, _ := os.ReadFile(dir + "/record.json")
			afterApp, _ := os.ReadFile(dir + "/privilege-application.json")
			if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID || string(beforeRecord) != string(afterRecord) || string(beforeApp) != string(afterApp) {
				t.Fatal("original instance/SQL replayed", e)
			}
			item["same_original_instance_on_reobserve"] = true
			item["implicit_mandatory_positive_claimed"] = false
			item["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
