//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMySQLRehearsalPrivilegesActualOriginalRoles(t *testing.T) {
	if os.Getenv("PANEL_M423_PRIVATE_ROLE_CONTEXT") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 private role context acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server       core.DatabaseServer        `json:"server"`
			Delivered    core.Database              `json:"delivered"`
			Backup       core.DatabaseBackup        `json:"backup"`
			SourceQuery  string                     `json:"source_query"`
			SourceResult string                     `json:"source_result"`
			Definer      core.DatabaseBackupDefiner `json:"definer"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &original) != nil || !original.Passed || len(original.Cases) != 2 {
		t.Fatal("unbound original M421 cases", e)
	}
	root := q + "/m423-private-privileges-v5"
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal("do not repeat successful private producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "original_M421_receipt_sha256": core.Hash(string(raw)), "new_product_jobs": 0, "new_archives": 0, "normal_importer_uses_component": false, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(root+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	for _, c := range original.Cases {
		t.Run(c.Server.ReleaseID, func(t *testing.T) {
			if c.Delivered.Name != "m421_roles_80" && c.Delivered.Name != "m421_roles_84" {
				t.Fatal("foreign target")
			}
			in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: c.Server, Database: c.Delivered, Backup: c.Backup}
			item := map[string]any{"request": in}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			casebase := root + "/" + c.Server.ReleaseID
			if e := os.Mkdir(casebase, 0700); e != nil {
				t.Fatal(e)
			}
			// Registry roots contain only their own attempts/admission metadata.
			// Context and QA receipts are siblings, never foreign registry entries.
			registry := casebase + "/rehearsals"
			if e := os.Mkdir(registry, 0700); e != nil {
				t.Fatal(e)
			}
			profile, e := captureMySQLRehearsalPrivileges(in, func(sql string) (string, error) { return mysqlQuery(ctx, in.Server, sql) })
			if e != nil || len(profile.Graph.Nodes) != 4 {
				t.Fatal("complete source role context", e)
			}
			if text, e := mysqlQuery(ctx, in.Server, "SELECT CONVERT(X'636166c3a9' USING utf8mb4),CONVERT(X'e4b8adf09f9880' USING utf8mb4);"); e != nil || text != "café\t中😀" {
				t.Fatal("source client Unicode round trip", e)
			}
			profilepath := casebase + "/context.json"
			if e = writeJSON(profilepath, profile); e != nil {
				t.Fatal(e)
			}
			profilebytes, _ := os.ReadFile(profilepath)
			item["context_sha256"] = core.Hash(string(profilebytes))
			item["source_authorization_sha256"] = profile.SourceAuthorization.SHA256
			item["full_graph_sha256"] = mysqlRehearsalGraphSHA(profile.Graph)
			persist()
			rec, e := importMySQLRehearsalAt(ctx, registry, mysqlBackups, in)
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(registry, in.AttemptID)
			defer func() {
				clean, stop := context.WithTimeout(context.Background(), 90*time.Second)
				defer stop()
				if e := stopMySQLRehearsalAt(clean, registry, in); e != nil {
					t.Error("stop original private instance", e)
					persist()
					return
				}
				cleanup, e := cleanupMySQLRehearsalAt(clean, registry, in, nil)
				item["cleanup_phase"] = cleanup.Phase
				item["cleanup_error"] = e != nil
				persist()
				if e != nil {
					t.Error(e)
				}
			}()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil {
				t.Fatal("private original archive import", e)
			}
			if _, e = observeMySQLRehearsal(ctx, p, rec); e != nil {
				t.Fatal("same binary/networkless namespace required", e)
			}
			props, e := mysqlRehearsalProperties(ctx, p)
			if e != nil {
				t.Fatal(e)
			}
			item["native_live_properties"] = props
			budget, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "--property=MainPID,ControlGroup,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,PrivateNetwork,DynamicUser,NoNewPrivileges").Output()
			if err != nil || !strings.Contains(string(budget), "MemoryHigh=335544320\n") || !strings.Contains(string(budget), "CPUQuotaPerSecUSec=1s\n") {
				t.Fatal("native budget observation", err)
			}
			item["native_live_budget"] = string(budget)
			item["native_binary_sha256"] = rec.BinarySHA256
			item["native_PID"] = rec.PID
			item["original_image"] = rec.Validation
			persist()
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			if text, e := query("SELECT CONVERT(X'636166c3a9' USING utf8mb4),CONVERT(X'e4b8adf09f9880' USING utf8mb4);"); e != nil || text != "café\t中😀" {
				t.Fatal("private client Unicode round trip", e)
			}
			use := "USE `" + in.Database.Name + "`;"
			oldread, e := query(use + c.SourceQuery)
			if e != nil || oldread == c.SourceResult || !strings.Contains(oldread, "NONE") {
				t.Fatal("original broad copy discrepancy not demonstrated", e)
			}
			// InnoDB writes are rolled back inside this private instance only.
			oldwrite, e := query(use + "START TRANSACTION;CALL denied_write();SELECT COUNT(*) FROM base_rows WHERE id=99;ROLLBACK;")
			if e != nil || oldwrite != "1" {
				t.Fatal("original broad copy did not demonstrate false allowed write", e)
			}
			item["old_broad_copy_read_differs"] = true
			item["old_broad_copy_wrongly_allowed_write_then_rolled_back"] = true
			persist()
			owned := map[core.DatabaseBackupDefiner]bool{}
			for _, name := range rec.DefinerCopies {
				owned[name] = true
			}
			// Inspect the whole exact account inventory before the first application.
			for _, node := range profile.Graph.Nodes {
				count, e := query("SELECT COUNT(*) FROM mysql.user WHERE " + mysqlDefinerWhere(node.Account) + ";")
				want := "0"
				if owned[node.Account] {
					want = "1"
				}
				if e != nil || count != want {
					t.Fatal("private foreign principal collision; not taken over", node.Account, e)
				}
			}
			plan, e := renderMySQLRehearsalPrivileges(profile.Graph)
			if e != nil {
				t.Fatal(e)
			}
			if e = writeJSON(casebase+"/apply-intent.json", map[string]any{"format": 1, "request_binding": mysqlRehearsalBinding(in), "context_sha256": item["context_sha256"], "phase": "applying", "before_SQL_sha256": core.Hash(plan.BeforeObjects), "after_SQL_sha256": core.Hash(plan.AfterObjects)}); e != nil {
				t.Fatal(e)
			}
			for _, node := range profile.Graph.Nodes {
				account := mysqlAccountNoBackslash(node.Account)
				statement := "CREATE USER " + account + " ACCOUNT LOCK;"
				if owned[node.Account] {
					statement = "REVOKE ALL PRIVILEGES, GRANT OPTION FROM " + account + ";SET DEFAULT ROLE NONE TO " + account + ";ALTER USER " + account + " ACCOUNT LOCK;"
				}
				if _, e = query(statement); e != nil {
					t.Fatal(e)
				}
			}
			// Archive already exists here; object-specific statements follow creation.
			if _, e = query(plan.BeforeObjects + plan.AfterObjects); e != nil {
				t.Fatal("typed context application", e)
			}
			if e = verifyMySQLRehearsalPrivileges(in, profile, query); e != nil {
				t.Fatal("full private role/grant graph mismatch", e)
			}
			actual, e := query(use + c.SourceQuery)
			if e != nil || actual != c.SourceResult {
				t.Fatal("private role execution context differs from actual target", e, actual)
			}
			if _, e = query(use + "CALL denied_write();"); e == nil || !strings.Contains(e.Error(), "MySQL 1142") {
				t.Fatal("private denied write not rejected", e)
			}
			if rows, e := query(use + "SELECT COUNT(*) FROM base_rows;SELECT COUNT(*) FROM base_rows WHERE id=99;"); e != nil || rows != "2\n0" {
				t.Fatal("private source rows changed", e)
			}
			image, e := inspectMySQLRestoreImage(in, query, func(tool string, args []string, input io.Reader, output io.Writer) error {
				return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, input, output)
			})
			if e != nil || image != *rec.Validation {
				t.Fatal("source data/DDL image changed while installing private privileges", e)
			}
			if e = writeJSON(casebase+"/apply-result.json", map[string]any{"format": 1, "request_binding": mysqlRehearsalBinding(in), "context_sha256": item["context_sha256"], "phase": "verified", "image": image, "read_matches_original_target": true, "write_rejected_1142": true}); e != nil {
				t.Fatal(e)
			}
			// Recheck the target read-only context and immutable profile bytes.
			target, e := captureMySQLRehearsalPrivileges(in, func(sql string) (string, error) { return mysqlQuery(ctx, in.Server, sql) })
			if e != nil || mysqlRehearsalGraphSHA(target.Graph) != mysqlRehearsalGraphSHA(profile.Graph) {
				t.Fatal("source authorization changed", e)
			}
			after, e := os.ReadFile(profilepath)
			if e != nil || string(after) != string(profilebytes) {
				t.Fatal("original execution context refreshed", e)
			}
			item["private_read_matches_original_target"] = true
			item["private_write_rejected_1142"] = true
			item["private_full_graph_matches"] = true
			item["source_context_preserved"] = true
			item["private_rows"] = 2
			item["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
