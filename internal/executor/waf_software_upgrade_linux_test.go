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
)

func saveWAFSoftwareFixture(t *testing.T, s *Service, g nginxGuard) {
	t.Helper()
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(dir, g.JobID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWAFSoftwareAttemptsObserveOriginalAndPreserveExplicitRetryOrigin(t *testing.T) {
	s, g := wafColdGuardFixture(t)
	job := core.ID()
	g.WAF.SoftwareJobID = job
	g.State = "rolled_back"
	saveWAFSoftwareFixture(t, s, g)
	in := core.WAFUpgradeRequest{JobID: job, AttemptID: g.JobID, Version: "2.6.0", Sites: []core.Site{}}
	own, _, err := s.wafUpgradeKnownAttempts(in)
	if err != nil || own == nil || own.JobID != g.JobID {
		t.Fatal("did not observe same original attempt", own, err)
	}
	in.AttemptID = core.ID()
	if _, _, err = s.wafUpgradeKnownAttempts(in); err == nil {
		t.Fatal("new attempt without explicit retry accepted")
	}
	in.Retry = true
	own, previous, err := s.wafUpgradeKnownAttempts(in)
	if err != nil || own != nil || len(previous) != 1 {
		t.Fatal(own, previous, err)
	}
	next := g
	next.JobID = in.AttemptID
	next.WAF = &nginxWAFGuard{Format: g.WAF.Format, SoftwareJobID: job, OldEngine: g.WAF.OldEngine, NewEngine: g.WAF.NewEngine, Files: g.WAF.Files}
	if !sameWAFUpgradeOrigin(next, g) {
		t.Fatal("same original image rejected")
	}
	next.WAF.Files.Changes = append([]wafConfigChange(nil), g.WAF.Files.Changes...)
	next.WAF.Files.Changes[1].OldData = append([]byte("operator changed origin\n"), next.WAF.Files.Changes[1].OldData...)
	if sameWAFUpgradeOrigin(next, g) {
		t.Fatal("explicit retry silently adopted edited configuration")
	}
	rawBefore, _ := os.ReadFile(filepath.Join(s.Config.StateDir, "nginx-switches", g.JobID+".json"))
	in.AttemptID = job
	if _, _, err = s.wafUpgradeKnownAttempts(in); err == nil {
		t.Fatal("software parent reused as attempt")
	}
	rawAfter, _ := os.ReadFile(filepath.Join(s.Config.StateDir, "nginx-switches", g.JobID+".json"))
	if string(rawBefore) != string(rawAfter) {
		t.Fatal("old retry evidence overwritten")
	}
}

func TestWAFSoftwareCompleteSiteInventoryRejectsMissingAndDuplicateEntries(t *testing.T) {
	s, _, id := wafBodyPlanFixture(t)
	site := core.Site{ID: id, Name: "own site", Slug: "own-site", Domain: "waf-upgrade.localhost", Status: "running"}
	if err := s.validateWAFUpgradeSites([]core.Site{site}); err != nil {
		t.Fatal(err)
	}
	for _, list := range [][]core.Site{nil, {}, {site, site}} {
		if s.validateWAFUpgradeSites(list) == nil {
			t.Fatal("missing/paginated/duplicate inventory accepted", list)
		}
	}
	foreign := site
	foreign.ID = core.ID()
	if s.validateWAFUpgradeSites([]core.Site{foreign}) == nil {
		t.Fatal("another site substituted for actual managed site")
	}
}

func TestWAFSoftwareUnknownTargetAndUnboundFieldsNeverReachNativeWork(t *testing.T) {
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		t.Fatal("unpublished or unrelated request reached native work")
		return "", nil
	})
	for _, request := range []struct{ path, body string }{
		{"/v1/software/nginx-waf/update", `{"version":"2.6.1","job_id":"` + core.ID() + `","attempt_id":"` + core.ID() + `","sites":[]}`},
		{"/v1/software/nginx-waf/configure", `{"version":"2.6.0","attempt_id":"` + core.ID() + `"}`},
		{"/v1/software/nginx-waf/install", `{"version":"2.5.2","settings":{"profile":"balanced","rate_per_second":20}}`},
		{"/v1/software/intrusion-prevention/update", `{"attempt_id":"` + core.ID() + `"}`},
	} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("POST", request.path, strings.NewReader(request.body)))
		if w.Code != 400 && w.Code != 409 {
			t.Fatal("unpublished operation admitted", w.Code, w.Body.String())
		}
	}
}

func TestWAFSoftwareReviewRejectsVersionChangeBeforePlanning(t *testing.T) {
	s, g := wafColdGuardFixture(t)
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.planWAFSoftwareUpgrade(core.WAFUpgradeRequest{
		JobID: core.ID(), AttemptID: core.ID(), Version: core.WAFVersion, VerifyOnly: true,
	}, before, g.OldID, g.WAF.OldEngine)
	if err == nil || !strings.Contains(err.Error(), "版本已变化") {
		t.Fatal("same-version request admitted a cold migration", err)
	}
}
