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

// One explicit collection of the known v2 failed private producer. Never starts,
// replays, changes its failed receipt, or touches installed database state.
func TestMySQLWholeRestoreCollectOriginalV2EncodingFailure(t *testing.T) {
	if os.Getenv("PANEL_M437_COLLECT_V2") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit collection of the original owned v2 source")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	const base = q + "/m437-finish-native-v2"
	if _, e := os.Lstat(q + "/m437-v2-encoding-collection.json"); !os.IsNotExist(e) {
		t.Fatal("original collection already exists or is uncertain", e)
	}
	raw, e := rehearsalPrivateBytes(base, "result.json", 1<<20)
	if e != nil || core.Hash(string(raw)) != "967553a3939c4e46f4140e47bb5b03b38192f7f4afedbe03552274a917540791" {
		t.Fatal("original v2 failed receipt changed", e)
	}
	var n struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Request         mysqlRehearsalRequest  `json:"request"`
			Operation       core.DatabaseOperation `json:"operation"`
			Guards          string                 `json:"guards"`
			Authentications int                    `json:"original_application_authentications"`
		} `json:"cases"`
	}
	if json.Unmarshal(raw, &n) != nil || n.Passed || len(n.Cases) != 1 {
		t.Fatal("wrong original failed producer")
	}
	c := n.Cases[0]
	if c.Request.AttemptID != "8168f843f21367743de85732daa2fa35" || c.Operation.Server.ReleaseID != "mysql-8.0.46" || c.Authentications != 2 || c.Guards != base+"/mysql-8-0-46/guards" {
		t.Fatal("original source identity changed")
	}
	r, e := readMySQLMaintenanceAdminAt(c.Guards, c.Operation.JobID)
	if e != nil || r.Phase != "retired" || r.Secret != "" {
		t.Fatal("original admin not safely retired", e)
	}
	g, e := readMySQLRestoreMaintenanceAt(c.Guards, c.Operation.JobID)
	if e != nil || g.Phase != "released" || g.Decision == nil || g.Decision.Outcome != "original_preserved" {
		t.Fatal("original access not released", e)
	}
	fs := mysqlMaintenanceAuthorityFS{State: base + "/mysql-8-0-46/state", Jobs: base + "/mysql-8-0-46/jobs", Guards: c.Guards, Overwrites: base + "/mysql-8-0-46/overwrites", Config: base + "/mysql-8-0-46/config", Backups: base + "/mysql-8-0-46/archives"}
	var job mysqlJob
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, c.Operation.JobID+".json", 2<<20, &job); e != nil {
		t.Fatal(e)
	}
	if _, e = readMySQLMaintenancePendingAuthorityAt(fs, c.Operation, job); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	sr := base + "/mysql-8-0-46/source"
	dir := filepath.Join(sr, c.Request.AttemptID)
	p, _ := planMySQLRehearsal(c.Request)
	query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
	got, e := query("SELECT id,HEX(label) FROM `" + c.Operation.Database.Name + "`.business ORDER BY id;SELECT CURRENT_USER(),@@GLOBAL.server_uuid,@@GLOBAL.event_scheduler,@@GLOBAL.offline_mode;")
	want := "1\t636166C3A9\n2\t6F726967696E616C\n44\t6E65772D61667465722D72656C65617365\nroot@localhost\t" + r.Original.UUID + "\tON\t0"
	if e != nil || got != want {
		t.Fatal("original new accepted data/root/global state not proven", e)
	}
	view, e := observeMySQLRestoreCleanupResultAt(ctx, fs, c.Operation)
	if e != nil || view.DatabaseStatus != "ready" || view.RestoreCleanup.Outcome != "original_preserved" {
		t.Fatal("original final view not proven", e)
	}
	before, e := rehearsalPrivateBytes(fs.Jobs, c.Operation.JobID+".json", 2<<20)
	if e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"passed": false, "original_failed_native_SHA256": core.Hash(string(raw)), "request": c.Request, "original_pending_job_SHA256": core.Hash(string(before)), "original_authentications": c.Authentications, "original_root_and_business_hex": got, "original_administrator_retired": true, "source_installed": false, "full_P0_passed": false}
	save := func() {
		if e := writeJSON(q+"/m437-v2-encoding-collection.json", report); e != nil {
			t.Error(e)
		}
	}
	builtinNativeStop(t, sr, c.Request, report, save)
	if t.Failed() {
		return
	}
	after, e := rehearsalPrivateBytes(fs.Jobs, c.Operation.JobID+".json", 2<<20)
	if e != nil || core.Hash(string(before)) != core.Hash(string(after)) {
		t.Fatal("collection rewrote original Root pending", e)
	}
	after, e = rehearsalPrivateBytes(base, "result.json", 1<<20)
	if e != nil || core.Hash(string(after)) != core.Hash(string(raw)) {
		t.Fatal("collection rewrote failed producer", e)
	}
	report["passed"], report["original_failed_receipt_unchanged"], report["original_pending_unchanged"] = true, true, true
	save()
}
