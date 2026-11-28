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

func TestMySQLRestoreActualEventPauseDrainAndOriginalState(t *testing.T) {
	mode := os.Getenv("PANEL_MYSQL_EVENT_DRAIN_QA")
	if mode != "m402-owned-drain-v1" && mode != "m402-owned-drain-diagnostic-v2" && mode != "m402-owned-drain-fixed-v3" {
		t.Skip("explicit private event-drain check required")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	root := q + "/m402-event-drain-v1"
	versions := []string{"mysql-8.0.46", "mysql-8.4.11"}
	if mode == "m402-owned-drain-diagnostic-v2" {
		root = q + "/m402-event-drain-diagnostic-v2"
		versions = []string{"mysql-8.0.46"}
	}
	if mode == "m402-owned-drain-fixed-v3" {
		root = q + "/m402-event-drain-fixed-v3"
	}
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original native producer exists; do not replay")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"started_at": core.Now(), "source_only": true, "normal_restore_integrated": false, "business_event_scheduler_changed": false, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(root+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	ctx, cancel := context.WithTimeout(t.Context(), 430*time.Second)
	defer cancel()
	for _, release := range versions {
		if !t.Run(release, func(t *testing.T) {
			var prior struct {
				Request mysqlRehearsalRequest `json:"request"`
				Passed  bool                  `json:"positive_check_passed"`
			}
			raw, e := os.ReadFile(q + "/m400-object-positive-v1/" + release + "-result.json")
			if e != nil || json.Unmarshal(raw, &prior) != nil || !prior.Passed {
				t.Fatal("retained archive proof absent", e)
			}
			in := prior.Request
			in.JobID, in.AttemptID = core.ID(), core.ID()
			base := root + "/" + release
			item := map[string]any{"request": in}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			rec, e := prepareMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in)
			item["prepare_phase"], item["prepare_error"] = rec.Phase, fmt.Sprint(e)
			persist()
			if rec.StateIdentity != nil {
				defer func() {
					clean, cancel := context.WithTimeout(context.Background(), 70*time.Second)
					defer cancel()
					p, _ := planMySQLRehearsal(in)
					dir := filepath.Join(base, in.AttemptID)
					diagnostic, diagnosticErr := mysqlRehearsalQuery(clean, dir, p, true, "SELECT @@GLOBAL.event_scheduler,@@GLOBAL.sql_mode;SELECT EVENT_SCHEMA,EVENT_NAME,DEFINER,TIME_ZONE,STARTS,LAST_EXECUTED,STATUS FROM information_schema.EVENTS ORDER BY EVENT_SCHEMA,EVENT_NAME;SELECT User,Host,Db,Insert_priv,Event_priv FROM mysql.db;\n")
					item["private_diagnostic"], item["private_diagnostic_error"] = diagnostic, fmt.Sprint(diagnosticErr)
					if raw, err := os.ReadFile(filepath.Join(p.State, "mysql.log")); err == nil {
						if len(raw) > 32768 {
							raw = raw[len(raw)-32768:]
						}
						item["private_error_log_tail"] = string(raw)
					}
					persist()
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
				t.Fatal("sandbox assumptions changed")
			}
			name, other, user := in.Database.Name, "m402_other", "m402u_"+core.ID()[:16]
			prefix := "`" + name + "`."
			privileges := "INSERT"
			if mode == "m402-owned-drain-fixed-v3" {
				privileges = "INSERT,EVENT"
			}
			query("CREATE DATABASE `" + name + "`;CREATE DATABASE `" + other + "`;CREATE TABLE " + prefix + "started(label VARCHAR(40) PRIMARY KEY,id BIGINT,actor VARCHAR(100));CREATE USER '" + user + "'@'localhost' ACCOUNT LOCK;GRANT " + privileges + " ON `" + mysqlRehearsalGrantPattern(name) + "`.* TO '" + user + "'@'localhost';\n")
			query("SET time_zone='+05:30';\nDELIMITER //\nCREATE DEFINER='" + user + "'@'localhost' EVENT " + prefix + "local_writer ON SCHEDULE EVERY 1 DAY STARTS CURRENT_TIMESTAMP + INTERVAL 1 SECOND ENABLE DO BEGIN INSERT INTO " + prefix + "started VALUES('nonroot',CONNECTION_ID(),CURRENT_USER());DO SLEEP(4);END//\nDELIMITER ;\n")
			query("SET time_zone='+00:00';\nDELIMITER //\nCREATE EVENT `" + other + "`.cross_writer ON SCHEDULE EVERY 1 DAY STARTS CURRENT_TIMESTAMP + INTERVAL 1 SECOND ENABLE DO BEGIN INSERT INTO " + prefix + "started VALUES('cross-schema-root',CONNECTION_ID(),CURRENT_USER());DO SLEEP(6);END//\nDELIMITER ;\nSET GLOBAL event_scheduler=ON;\n")
			waitFor := func(sql, want string, limit time.Duration) {
				t.Helper()
				deadline := time.Now().Add(limit)
				for time.Now().Before(deadline) {
					if query(sql) == want {
						return
					}
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-time.After(100 * time.Millisecond):
					}
				}
				t.Fatal("native condition did not arrive", sql, want)
			}
			waitFor("SELECT COUNT(*) FROM "+prefix+"started;\n", "2", 12*time.Second)
			raw = []byte(query("SELECT JSON_ARRAYAGG(JSON_OBJECT('id',ID,'user',USER,'db',DB,'command',COMMAND)) FROM information_schema.PROCESSLIST WHERE COMMAND='Connect';\n"))
			var workers []struct {
				ID      uint64 `json:"id"`
				User    string `json:"user"`
				DB      string `json:"db"`
				Command string `json:"command"`
			}
			if json.Unmarshal(raw, &workers) != nil || len(workers) != 2 {
				t.Fatal("actual two event workers absent", string(raw))
			}
			seenUser, seenOther := false, false
			for _, w := range workers {
				if w.Command != "Connect" {
					t.Fatal("unknown worker command")
				}
				seenUser = seenUser || w.User == user
				seenOther = seenOther || w.DB == other && w.User == "root"
			}
			if !seenUser || !seenOther {
				t.Fatal("nonroot/cross-schema executing identities missing", workers)
			}
			item["active_workers"] = workers
			drainSamples := []string{}
			mutations := []string{}
			adapter := func(c context.Context, sql string) (string, error) {
				if strings.Contains(sql, "KILL") || strings.Contains(sql, "ALTER EVENT") || strings.Contains(sql, "DROP") {
					t.Fatal("drain mutated data/event or forced a kill")
				}
				got, e := mysqlRehearsalQuery(c, dir, p, true, sql)
				if strings.HasPrefix(sql, "SET ") {
					mutations = append(mutations, sql)
				}
				if strings.Contains(sql, "PROCESSLIST") && len(drainSamples) < 100 {
					drainSamples = append(drainSamples, got)
				}
				return got, e
			}
			original, e := inspectMySQLRestoreEventState(ctx, adapter)
			if e != nil || original != "ON" {
				t.Fatal("original scheduler unreadable", e)
			}
			if e = pauseAndDrainMySQLRestoreEvents(ctx, adapter, original); e != nil {
				t.Fatal(e)
			}
			if len(drainSamples) < 2 || drainSamples[0] == "OFF\t0" || drainSamples[len(drainSamples)-1] != "OFF\t0" {
				t.Fatal("did not observe natural active-to-drained transition", drainSamples)
			}
			if query("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND='Connect';\n") != "0" {
				t.Fatal("worker still executing")
			}
			statuses := query("SELECT EVENT_NAME,STATUS,TIME_ZONE,DEFINER FROM information_schema.EVENTS WHERE EVENT_SCHEMA IN ('" + name + "','" + other + "') ORDER BY EVENT_NAME;\n")
			if !strings.Contains(statuses, "cross_writer\tENABLED\t+00:00\troot@localhost") || !strings.Contains(statuses, "local_writer\tENABLED\t+05:30\t"+user+"@localhost") {
				t.Fatal("event definition/status/time zone changed", statuses)
			}
			if e = restoreMySQLRestoreEventState(ctx, adapter, original); e != nil {
				t.Fatal(e)
			}
			if query("SELECT @@GLOBAL.event_scheduler;\n") != "ON" {
				t.Fatal("original ON not restored")
			}
			item["natural_drain_samples"], item["original_events_status_timezone_definer"], item["no_forced_kill"], item["original_ON_restored"] = drainSamples, statuses, true, true
			// An early caller deadline must not authorize data replacement. Restore
			// the original scheduler as an abort would, then let the worker finish.
			query("DELIMITER //\nCREATE EVENT " + prefix + "slow_writer ON SCHEDULE EVERY 1 DAY STARTS CURRENT_TIMESTAMP + INTERVAL 1 SECOND ENABLE DO BEGIN INSERT INTO " + prefix + "started VALUES('deadline',CONNECTION_ID(),CURRENT_USER());DO SLEEP(8);END//\nDELIMITER ;\n")
			waitFor("SELECT COUNT(*) FROM "+prefix+"started;\n", "3", 12*time.Second)
			short, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
			err := pauseAndDrainMySQLRestoreEvents(short, adapter, "ON")
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("live worker deadline allowed progress", err)
			}
			if query("SELECT @@GLOBAL.event_scheduler;\n") != "OFF" {
				t.Fatal("failure hid paused scheduler state")
			}
			if e = restoreMySQLRestoreEventState(ctx, adapter, "ON"); e != nil {
				t.Fatal(e)
			}
			waitFor("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND='Connect';\n", "0", 12*time.Second)
			if query("SELECT COUNT(*) FROM "+prefix+"started;\n") != "3" {
				t.Fatal("abort changed target data")
			}
			item["deadline_refused_data_replacement"], item["abort_restored_ON_and_worker_finished_without_kill"] = true, true
			query("SET GLOBAL event_scheduler=OFF;\n")
			before := len(mutations)
			if e = pauseAndDrainMySQLRestoreEvents(ctx, adapter, "OFF"); e != nil {
				t.Fatal(e)
			}
			if e = restoreMySQLRestoreEventState(ctx, adapter, "OFF"); e != nil {
				t.Fatal(e)
			}
			if query("SELECT @@GLOBAL.event_scheduler;\n") != "OFF" || len(mutations) != before {
				t.Fatal("original OFF changed")
			}
			item["original_OFF_preserved_without_mutation"], item["product_mutations"], item["private_rows"] = true, mutations, 3
			persist()
		}) {
			return
		}
	}
}
