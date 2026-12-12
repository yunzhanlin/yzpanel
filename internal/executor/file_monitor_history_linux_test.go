//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fileMonitorDetailFixture(t *testing.T) (*Service, string, moduleEvent, fileMonitorHistoryDetail) {
	t.Helper()
	s, site, _ := appReliabilityFixture(t)
	fixtureWrite(t, s, site, "original.txt", "original private fixture")
	if _, err := s.moduleIntegrity(context.Background(), "file-monitor", "baseline", core.AppModuleInput{SiteID: site}); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, s, site, "original.txt", "changed private fixture")
	result, err := s.moduleIntegrity(context.Background(), "file-monitor", "check", core.AppModuleInput{SiteID: site})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.appendModuleEvent("file-monitor", "check", "inotify", core.AppModuleInput{SiteID: site, Password: "never-persist-password", Token: "never-persist-token"}, result, nil); err != nil {
		t.Fatal(err)
	}
	history, err := s.moduleHistory("file-monitor", core.AppModuleInput{})
	if err != nil {
		t.Fatal(err)
	}
	event := history.(map[string]any)["history"].([]moduleEvent)[0]
	out, err := s.fileMonitorHistoryDetail(event.ID)
	if err != nil {
		t.Fatal(err)
	}
	response := out.(map[string]any)
	detail := response["detail"].(*fileMonitorHistoryDetail)
	if response["state"] != "available" || len(detail.Rows) != 1 || detail.Rows[0].Kind != "modified" || detail.Rows[0].Before != core.Hash("original private fixture") || detail.Rows[0].After != core.Hash("changed private fixture") {
		t.Fatal(response)
	}
	return s, site, event, *detail
}
func TestFileMonitorHistoryActualComparisonRestartAndReadOnly(t *testing.T) {
	s, site, event, _ := fileMonitorDetailFixture(t)
	original := filepath.Join(s.Config.SitesDir, site, "public", "original.txt")
	if raw, err := os.ReadFile(original); err != nil || string(raw) != "changed private fixture" {
		t.Fatal("history changed site content", err)
	}
	dbPath := filepath.Join(s.moduleDir("file-monitor"), "history.sqlite")
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(dbPath)
	restarted := New(s.Config)
	for i := 0; i < 3; i++ {
		out, err := restarted.fileMonitorHistoryDetail(event.ID)
		if err != nil || out.(map[string]any)["state"] != "available" {
			t.Fatal(out, err)
		}
	}
	after, err := os.ReadFile(dbPath)
	newStat, _ := os.Stat(dbPath)
	if err != nil || string(before) != string(after) || stat.ModTime() != newStat.ModTime() {
		t.Fatal("read mutated original ledger", err)
	}
	for _, secret := range []string{"changed private fixture", "original private fixture", "never-persist-password", "never-persist-token"} {
		if strings.Contains(string(after), secret) {
			t.Fatal("retained raw content or credential", secret)
		}
	}
}
func TestFileMonitorHistoryLegacyMissingAndExpiredAreDistinct(t *testing.T) {
	s, _, event, _ := fileMonitorDetailFixture(t)
	db, err := s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`DELETE FROM file_monitor_details WHERE event_id=?`, event.ID); err != nil {
		t.Fatal(err)
	}
	db.Close()
	out, err := s.fileMonitorHistoryDetail(event.ID)
	if err != nil || out.(map[string]any)["state"] != "expired" || out.(map[string]any)["detail"] != (*fileMonitorHistoryDetail)(nil) {
		t.Fatal(out, err)
	}
	legacy := moduleEvent{ID: core.ID(), Time: core.Now(), Action: "check", Trigger: "manual", Outcome: "succeeded"}
	old, _, _ := appReliabilityFixture(t)
	if err = moduleWrite(filepath.Join(old.moduleDir("file-monitor"), "history.json"), []moduleEvent{legacy}); err != nil {
		t.Fatal(err)
	}
	out, err = old.fileMonitorHistoryDetail(legacy.ID)
	if err != nil || out.(map[string]any)["state"] != "legacy" {
		t.Fatal(out, err)
	}
	if _, err = os.Stat(filepath.Join(old.moduleDir("file-monitor"), "history.sqlite")); !os.IsNotExist(err) {
		t.Fatal("legacy read created database", err)
	}
	if _, err = old.fileMonitorHistoryDetail(core.ID()); err == nil {
		t.Fatal("missing record became empty/clean")
	}
}
func TestFileMonitorHistoryCorruptionAndLinkEvidencePreserved(t *testing.T) {
	for _, kind := range []string{"detail-sha", "summary-binding", "unknown-field", "duplicate-field", "invalid-site", "table-missing", "database-symlink"} {
		t.Run(kind, func(t *testing.T) {
			s, _, event, detail := fileMonitorDetailFixture(t)
			db, err := s.openModuleLedger(context.Background(), "file-monitor")
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "detail-sha":
				_, err = db.Exec(`UPDATE file_monitor_details SET detail_sha=?`, strings.Repeat("0", 64))
			case "summary-binding":
				_, err = db.Exec(`UPDATE file_monitor_details SET summary_sha=?`, strings.Repeat("0", 64))
			case "unknown-field", "duplicate-field", "invalid-site":
				raw, _ := json.Marshal(detail)
				if kind == "invalid-site" {
					detail.Rows[0].SiteID = core.ID()
					raw, _ = json.Marshal(detail)
				} else {
					extra := `,"unexpected":"private-payload"}`
					if kind == "duplicate-field" {
						extra = `,"format":1}`
					}
					raw = append(raw[:len(raw)-1], []byte(extra)...)
				}
				_, err = db.Exec(`UPDATE file_monitor_details SET payload=?,detail_sha=?`, string(raw), fileMonitorHistorySHA(raw))
			case "table-missing":
				_, err = db.Exec(`DROP TABLE file_monitor_details`)
			}
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(s.moduleDir("file-monitor"), "history.sqlite")
			if kind == "database-symlink" {
				if err = os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink(path+".preserved", path); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if out, err := s.fileMonitorHistoryDetail(event.ID); err == nil {
				t.Fatal("unverified detail accepted", out)
			}
			after, err := os.ReadFile(path)
			if err != nil || string(before) != string(after) {
				t.Fatal("corrupt evidence overwritten", err)
			}
		})
	}
}
func TestFileMonitorHistoryDetailBoundsAndInvalidResult(t *testing.T) {
	event := moduleEvent{ID: core.ID(), Time: core.Now(), Action: "check", Trigger: "manual", Outcome: "succeeded", Changes: 205}
	site := core.ID()
	changes := []moduleChange{}
	for i := 0; i < 205; i++ {
		changes = append(changes, moduleChange{Path: strings.Repeat("x", i+1) + ".txt", Kind: "created", After: core.Hash("synthetic")})
	}
	result := map[string]any{"sites": []any{map[string]any{"site_id": site, "signature_verified": true, "changes_count": 205, "changes": changes, "secret": "unretained"}}}
	detail, err := fileMonitorDetailFromResult("file-monitor", event, result)
	if err != nil || len(detail.Rows) != 200 || !detail.Limited || detail.Total != 205 {
		t.Fatal(detail, err)
	}
	for _, edit := range []func(map[string]any){func(v map[string]any) { v["signature_verified"] = false }, func(v map[string]any) { v["site_id"] = "../outside" }, func(v map[string]any) { v["changes_count"] = 204 }, func(v map[string]any) {
		v["changes"] = []moduleChange{{Path: "../outside", Kind: "created", After: core.Hash("x")}}
		v["changes_count"] = 205
	}} {
		v := map[string]any{"site_id": site, "signature_verified": true, "changes_count": 205, "changes": changes}
		edit(v)
		if _, err = fileMonitorDetailFromResult("file-monitor", event, map[string]any{"sites": []any{v}}); err == nil {
			t.Fatal("invalid trusted output retained")
		}
	}
}
func TestFileMonitorHistoryDetailAtomicRollbackAndRetention(t *testing.T) {
	s, _, event, detail := fileMonitorDetailFixture(t)
	bad := event
	bad.ID = core.ID()
	broken := detail
	broken.EventID = bad.ID
	broken.Total++
	if err := s.saveModuleLedger("file-monitor", nil, &bad, &broken); err == nil {
		t.Fatal("bad detail committed")
	}
	db, err := s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRow(`SELECT count(*) FROM module_events WHERE event_id=?`, bad.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("summary committed without detail", count, err)
	}
	// Synthetic disposable detail rows exercise byte and row retention. Original
	// summaries remain untouched, and the newest real detail must remain readable.
	_, err = db.Exec(`WITH RECURSIVE n(x) AS(SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<8200) INSERT INTO module_events(seq,event_id,created_at,site_id,resource_id,payload) SELECT x+100,printf('%032x',x+100),strftime('%s','now'),'','','{}' FROM n`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO file_monitor_details SELECT seq,event_id,'','',printf('%04200d',seq) FROM module_events WHERE seq>100`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	next := event
	next.ID = core.ID()
	detail.EventID = next.ID
	if err = s.saveModuleLedger("file-monitor", nil, &next, &detail); err != nil {
		t.Fatal(err)
	}
	db, err = s.openModuleLedger(context.Background(), "file-monitor")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var size int
	if err = db.QueryRow(`SELECT count(*),COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM file_monitor_details`).Scan(&count, &size); err != nil || count > fileMonitorDetailRows || size > fileMonitorDetailBudget {
		t.Fatal(count, size, err)
	}
	if out, err := s.fileMonitorHistoryDetail(next.ID); err != nil || out.(map[string]any)["state"] != "available" {
		t.Fatal(out, err)
	}
}
func TestFileMonitorHistoryDetailRouteRejectsBeforeRead(t *testing.T) {
	s, _, event, _ := fileMonitorDetailFixture(t)
	for _, suffix := range []string{"bad", event.ID + "?event=" + event.ID} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/app-modules/file-monitor/history/"+suffix, nil))
		if w.Code != 400 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/app-modules/file-monitor/history/"+event.ID, nil))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestFileMonitorScheduledPHPDetectionPreservesContentAndHistory(t *testing.T) {
	s, site, _ := appReliabilityFixture(t)
	const app = "file-monitor"
	const fixture = "<?php function example_decode_text() { return base64_decode('QQ=='); }"
	ctx := context.Background()
	if _, err := s.moduleIntegrity(ctx, app, "baseline", core.AppModuleInput{SiteID: site}); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, s, site, "ordinary.php", fixture)
	input := core.AppModuleInput{SiteID: site}
	start, err := s.moduleIntegrity(ctx, app, "check", input)
	if err != nil {
		t.Fatal(err)
	}
	find := func(value any) moduleChange {
		t.Helper()
		for _, raw := range value.(map[string]any)["sites"].([]any) {
			for _, change := range raw.(map[string]any)["changes"].([]moduleChange) {
				if change.Path == "ordinary.php" {
					return change
				}
			}
		}
		t.Fatal("original fixture change missing")
		return moduleChange{}
	}
	if find(start).PHPScan != nil {
		t.Fatal("existing policy enabled automatic detection without a save")
	}
	policy, err := s.readIntegrityPolicy(app, site)
	if err != nil {
		t.Fatal(err)
	}
	input.ExpectedRevision = policy.Revision
	enabled := true
	input.MonitorPHPChanges = &enabled
	if _, err := s.moduleIntegrityControl(app, "watch-mode", input); err != nil {
		t.Fatal(err)
	}
	next, err := s.readIntegrityPolicy(app, site)
	if err != nil || !next.MonitorPHPChanges || next.Revision != policy.Revision+1 {
		t.Fatal(next, err)
	}
	s.runDueIntegrityContext(ctx, time.Now().UTC().Add(2*time.Minute))
	history, err := s.moduleHistory(app, core.AppModuleInput{SiteID: site})
	if err != nil {
		t.Fatal(err)
	}
	events := history.(map[string]any)["history"].([]moduleEvent)
	if len(events) != 1 || events[0].Trigger != "scheduled" || events[0].Outcome != "succeeded" || events[0].Changes != 1 {
		t.Fatal(events)
	}
	stored, err := s.fileMonitorHistoryDetail(events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	detail := stored.(map[string]any)["detail"].(*fileMonitorHistoryDetail)
	row := detail.Rows[0]
	if row.Path != "ordinary.php" || row.After != core.Hash(fixture) || row.PHPScan == nil ||
		row.PHPScan.State != "checked" || len(row.PHPScan.Rules) != 1 || row.PHPScan.Rules[0] != "encoded-code" {
		t.Fatalf("unexpected detector receipt: %+v", row)
	}
	raw, err := os.ReadFile(filepath.Join(s.Config.SitesDir, site, "public", "ordinary.php"))
	if err != nil || string(raw) != fixture {
		t.Fatal("site changed during read-only detection", err)
	}
	wire, err := json.Marshal(stored)
	if err != nil || strings.Contains(string(wire), "QQ==") || strings.Contains(string(wire), "example_decode_text") {
		t.Fatal("retained PHP detection exposed the original code", err)
	}
	f, err := s.openFiles(site)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	change := row.moduleChange
	remaining := 0
	if got := inspectFileMonitorPHPChange(ctx, f, change, int64(len(fixture)), &remaining); got.State != "limited" || len(got.Rules) != 0 {
		t.Fatal("exhausted limit reported a checked result", got)
	}
	remaining = 1
	change.After = core.Hash("different version of file")
	if got := inspectFileMonitorPHPChange(ctx, f, change, int64(len(fixture)), &remaining); got.State != "unverified" || len(got.Rules) != 0 {
		t.Fatal("different file version reported a checked result", got)
	}
}
