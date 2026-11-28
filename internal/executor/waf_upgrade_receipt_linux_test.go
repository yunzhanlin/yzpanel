//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWAFUpgradeObservationUsesOriginalAttemptWithoutLivePolicyOrMutation(t *testing.T) {
	for _, state := range []string{"pending", "committed", "rolled_back", "aborted"} {
		t.Run(state, func(t *testing.T) {
			s, g := wafColdGuardFixture(t)
			job := core.ID()
			g.WAF.SoftwareJobID, g.State = job, state
			dir := filepath.Join(s.Config.StateDir, "nginx-switches")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(g)
			path := filepath.Join(dir, g.JobID+".json")
			if err := atomicWrite(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			identity, _ := os.Stat(path)
			// The historical attempt must still be observable after later policy
			// edits, even while a producer owns the ordinary write mutex.
			if err := os.WriteFile(s.softwareManifestPath("nginx-waf"), []byte("later unrelated policy image\n"), 0600); err != nil {
				t.Fatal(err)
			}
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("read-only observation invoked a service operation")
				return "", nil
			}
			s.Config.RunWait = func(context.Context, time.Duration, string, ...string) (string, error) {
				t.Fatal("read-only observation invoked native validation")
				return "", nil
			}
			mux := http.NewServeMux()
			s.softwareRoutes(mux)
			s.mu.Lock()
			defer s.mu.Unlock()
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/software/nginx-waf/upgrades/"+job+"/"+g.JobID, nil))
			var got core.WAFUpgradeReceipt
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.JobID != job || got.AttemptID != g.JobID || got.State != state || got.SourceVersion != "2.5.2" || got.TargetVersion != "2.6.0" || got.Revision != got.BeforeRevision+1 {
				t.Fatal("original receipt lost", w.Code, w.Body.String())
			}
			after, _ := os.Stat(path)
			current, _ := os.ReadFile(path)
			if !os.SameFile(identity, after) || string(current) != string(data) {
				t.Fatal("observation rewrote original attempt")
			}
			for _, route := range []struct {
				job, attempt string
				status       int
			}{{core.ID(), g.JobID, 409}, {job, core.ID(), 404}, {job, "bad", 400}, {job, job, 400}} {
				w = httptest.NewRecorder()
				mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/software/nginx-waf/upgrades/"+route.job+"/"+route.attempt, nil))
				if w.Code != route.status {
					t.Fatal("unrelated attempt accepted", route, w.Code)
				}
			}
		})
	}
}

func TestWAFUpgradeObservationRejectsAnonymousOrCorruptGuard(t *testing.T) {
	s, g := wafColdGuardFixture(t)
	if _, err := s.wafUpgradeReceipt(g, core.ID(), g.JobID); err == nil {
		t.Fatal("private format test promoted into a software job receipt")
	}
	job := core.ID()
	g.WAF.SoftwareJobID = job
	g.WAF.Files.Digests = nil
	if _, err := s.wafUpgradeReceipt(g, job, g.JobID); err == nil {
		t.Fatal("incomplete original attempt observed as committed")
	}
}
