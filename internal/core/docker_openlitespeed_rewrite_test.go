package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOpenLiteSpeedRewriteApplyBindsPreviewAndRequiresAdminCSRF(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-rewrite-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-rewrite-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	path := "/api/docker/projects/" + project + "/openlitespeed-rewrite/apply"
	original, candidate := Hash("old"), Hash("new")
	enabled := true
	body, err := json.Marshal(OpenLiteSpeedRewriteRequest{
		Site: "Example", Enabled: &enabled, ExpectedSHA256: original, ExpectedCandidate: candidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := OpenLiteSpeedRewriteResult{ProjectID: project, Site: "Example", State: "applied",
		CurrentSHA256: original, NextSHA256: candidate}
	calls := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		var req OpenLiteSpeedRewriteRequest
		if r.Method != http.MethodPost || r.URL.Path != "/v1/docker/projects/"+project+"/openlitespeed-rewrite/apply" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Site != "Example" || req.Enabled == nil || !*req.Enabled ||
			req.ExpectedSHA256 != original || req.ExpectedCandidate != candidate {
			t.Errorf("unexpected executor request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		calls++
		_ = json.NewEncoder(w).Encode(result)
	})
	if w := call(http.MethodPost, path, string(body), viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer returned %d", w.Code)
	}
	if w := call(http.MethodPost, path, string(body), adminCookie, ""); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF returned %d", w.Code)
	}
	if w := call(http.MethodPost, path, `{"site":"Example","enabled":true}`, adminCookie, adminCSRF); w.Code != http.StatusBadRequest || calls != 0 {
		t.Fatalf("missing preview returned %d, dispatched %d requests", w.Code, calls)
	}
	if w := call(http.MethodPost, path, string(body), adminCookie, adminCSRF); w.Code != http.StatusOK {
		t.Fatalf("verified apply returned %d", w.Code)
	}
	result.NextSHA256 = original
	if w := call(http.MethodPost, path, string(body), adminCookie, adminCSRF); w.Code != http.StatusBadGateway {
		t.Fatalf("mismatched apply receipt returned %d", w.Code)
	}
}
