//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestFileMonitorPoliciesAfterHundredRemainOperational(t *testing.T) {
	svc, _, _ := appReliabilityFixture(t)
	const app = "file-monitor"
	key, err := svc.moduleBaselineKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 100; i++ {
		id := fmt.Sprintf("%032x", i)
		baseline := moduleBaseline{SiteID: id, CreatedAt: core.Now(), Files: map[string]moduleFile{}}
		baseline.Signature = baselineSignature(baseline, key)
		if err := moduleWrite(filepath.Join(svc.moduleDir(app), "baselines", id, "baseline.json"), baseline); err != nil {
			t.Fatal(err)
		}
		if err := moduleWrite(svc.integrityControlPath(app, id), moduleIntegrityPolicy{
			SiteID: id, Revision: 1, Enabled: false, Interval: 60, LastState: "paused",
		}); err != nil {
			t.Fatal(err)
		}
	}

	const site = "ffffffffffffffffffffffffffffffff"
	root := filepath.Join(svc.Config.SitesDir, site)
	if err := os.MkdirAll(filepath.Join(root, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".panel-site.json"), []byte(`{"id":"`+site+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, svc, site, "keep.txt", "baseline content")
	realtimeBaseline(t, svc, app, site, false, nil)

	if err := svc.writeModuleRetrospectiveRecord(app, "last-report.json", map[string]any{
		"time": core.Now(), "action": "check", "result": map[string]any{"existing": true},
	}); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(svc.moduleDir(app), "last-report.json")
	before, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.appModuleRoutes(mux)
	read := func(query string, first int, total int, firstSite string) map[string]any {
		t.Helper()
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/app-modules/file-monitor/policies?"+query, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("policy page %q: %d %s", query, response.Code, response.Body)
		}
		var page struct {
			ReadOnly bool             `json:"read_only"`
			Total    int              `json:"total"`
			Offset   int              `json:"offset"`
			Policies []map[string]any `json:"policies"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if !page.ReadOnly || page.Offset != first || page.Total != total || len(page.Policies) == 0 ||
			page.Policies[0]["site_id"] != firstSite || page.Policies[0]["signature_verified"] != true {
			t.Fatalf("unexpected page for %q: %+v", query, page)
		}
		return page.Policies[0]
	}
	read("limit=50", 0, 101, fmt.Sprintf("%032x", 1))
	end := read("offset=100&limit=50", 100, 101, site)
	read("offset=900&limit=50", 100, 101, site)
	read("site_id="+site+"&limit=1", 0, 1, site)
	if after, err := os.ReadFile(reportPath); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("read-only requests replaced the original report: %v", err)
	}
	revision := int64(end["revision"].(float64))
	if _, err := svc.moduleIntegrityControl(app, "pause", core.AppModuleInput{SiteID: site, ExpectedRevision: revision}); err != nil {
		t.Fatal(err)
	}
	if paused := read("offset=100&limit=50", 100, 101, site); paused["enabled"] != false || paused["revision"] != float64(revision+1) {
		t.Fatalf("could not verify last-page pause: %+v", paused)
	}
	if _, err := svc.moduleIntegrityControl(app, "resume", core.AppModuleInput{SiteID: site, ExpectedRevision: revision}); err == nil {
		t.Fatal("accepted stale last-page revision")
	}
	if _, err := svc.moduleIntegrityControl(app, "resume", core.AppModuleInput{SiteID: site, ExpectedRevision: revision + 1}); err != nil {
		t.Fatal(err)
	}
	if resumed := read("offset=100&limit=50", 100, 101, site); resumed["enabled"] != true || resumed["revision"] != float64(revision+2) {
		t.Fatalf("could not verify last-page resume: %+v", resumed)
	}

	due := time.Now().Add(48 * time.Hour)
	svc.runDueIntegrityContext(context.Background(), due)
	if checked := realtimePolicy(t, svc, app, site); checked.LastCheckAt != "" {
		t.Fatal("the first scheduled batch exceeded its 100-policy bound")
	}
	svc.runDueIntegrityContext(context.Background(), due)
	if checked := realtimePolicy(t, svc, app, site); checked.LastCheckAt == "" || checked.LastTrigger != "scheduled" || checked.LastState != "succeeded" {
		t.Fatalf("later policy did not receive its scheduled check: %+v", checked)
	}

	realtimeWorker(t, svc)
	realtimeReady(t, svc, app, site, 1)
	fixtureWrite(t, svc, site, "keep.txt", "new filesystem content")
	realtimeChange(t, svc, app, site, "keep.txt", "modified", core.Hash("new filesystem content"))
}
