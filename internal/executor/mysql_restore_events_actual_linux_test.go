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
	"strings"
	"testing"
	"time"
)

// A real non-networked private mysqld is used to observe active event workers
// with Performance Schema disabled. No business-instance global is changed.
func TestMySQLRestoreActualRunningEventIdentity(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_EVENT_IDENTITY_QA") != "m402-owned-v1" {
		t.Skip("explicit private event-worker native check required")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	const root = q + "/m402-event-identity-v1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original producer exists; do not replay")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"started_at": core.Now(), "source_only": true, "business_event_scheduler_changed": false, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(root+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	ctx, cancel := context.WithTimeout(t.Context(), 380*time.Second)
	defer cancel()
	for _, release := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		if !t.Run(release, func(t *testing.T) {
			var prior struct {
				Request mysqlRehearsalRequest `json:"request"`
				Passed  bool                  `json:"positive_check_passed"`
			}
			raw, e := os.ReadFile(q + "/m400-object-positive-v1/" + release + "-result.json")
			if e != nil || json.Unmarshal(raw, &prior) != nil || !prior.Passed {
				t.Fatal("original archive evidence absent", e)
			}
			in := prior.Request
			in.JobID, in.AttemptID = core.ID(), core.ID()
			base := root + "/" + release
			item := map[string]any{"request": in, "original_business_global_changed": false}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			rec, e := prepareMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in)
			item["prepare_phase"], item["prepare_error"] = rec.Phase, fmt.Sprint(e)
			persist()
			if rec.StateIdentity != nil {
				defer func() {
					clean, cancel := context.WithTimeout(context.Background(), 70*time.Second)
					defer cancel()
					if e := stopMySQLRehearsalAt(clean, base, in); e != nil {
						t.Error(e)
						return
					}
					c, e := cleanupMySQLRehearsalAt(clean, base, in, nil)
					item["cleanup_phase"], item["cleanup_error"] = c.Phase, fmt.Sprint(e)
					persist()
					if e != nil {
						t.Error(e)
					}
				}()
			}
			if e != nil {
				t.Fatal(e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(base, in.AttemptID)
			query := func(sql string) string {
				t.Helper()
				v, e := mysqlRehearsalQuery(ctx, dir, p, true, sql)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			if query("SELECT @@performance_schema,@@skip_networking,@@event_scheduler;\n") != "0\t1\tOFF" {
				t.Fatal("private sandbox assumptions changed")
			}
			name := in.Database.Name
			gate := "m402_" + core.ID()
			prefix := "`" + name + "`."
			query("CREATE DATABASE `" + name + "`;CREATE TABLE " + prefix + "event_started(id BIGINT PRIMARY KEY,actor VARCHAR(100));\n")
			// The event remains alive for a bounded real interval after its first
			// durable row. Its database and authentic process identity can be read.
			query("DELIMITER //\nCREATE EVENT " + prefix + "live_worker ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 SECOND ON COMPLETION PRESERVE ENABLE DO BEGIN INSERT INTO " + prefix + "event_started VALUES(CONNECTION_ID(),CURRENT_USER());DO SLEEP(18);END//\nDELIMITER ;\nSET GLOBAL event_scheduler=ON;\n")
			deadline := time.Now().Add(12 * time.Second)
			id := ""
			for time.Now().Before(deadline) {
				id = query("SELECT id FROM " + prefix + "event_started LIMIT 1;\n")
				if id != "" {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(100 * time.Millisecond):
				}
			}
			if id == "" || strings.ContainsAny(id, "; '\n") {
				t.Fatal("event did not start or identity invalid", id)
			}
			observe := "SELECT JSON_OBJECT('id',ID,'user',USER,'host',HOST,'db',DB,'command',COMMAND,'state',STATE,'info',INFO) FROM information_schema.PROCESSLIST WHERE ID=" + id + ";\n"
			before := query(observe)
			var identity map[string]any
			if json.Unmarshal([]byte(before), &identity) != nil {
				t.Fatal("worker process not present", before)
			}
			query("SET GLOBAL event_scheduler=OFF;\n")
			after := query(observe)
			var still map[string]any
			if json.Unmarshal([]byte(after), &still) != nil {
				t.Fatal("worker unexpectedly absent; cannot prove drain need", after)
			}
			if query("SELECT @@event_scheduler;\n") != "OFF" {
				t.Fatal("private scheduler did not stop")
			}
			item["worker_before_OFF"], item["worker_after_OFF"], item["scheduler_OFF_worker_still_running"], item["fixture_marker"] = identity, still, true, gate
			item["actor"] = query("SELECT actor FROM " + prefix + "event_started;\n")
			persist()
			// Only this fixture's exact observed connection is terminated. This is
			// diagnostic cleanup, not a guessed product worker selector.
			query("KILL CONNECTION " + id + ";\n")
			deadline = time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if query("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID="+id+";\n") == "0" {
					item["fixture_worker_drained"] = true
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(100 * time.Millisecond):
				}
			}
			if item["fixture_worker_drained"] != true {
				t.Fatal("original event worker did not drain")
			}
			persist()
		}) {
			return
		}
	}
}
