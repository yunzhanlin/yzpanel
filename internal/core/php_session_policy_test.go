package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestPHPSessionPolicyRequiresGlobalAuthorityAndExactRelease(t *testing.T) {
	store := testStore(t)
	owner := accessUser(t, store, "php-session-owner", "admin", nil)
	delegate := accessUser(t, store, "php-session-delegate", "admin", []string{"sites"})
	server, request, login := diskHostHTTPServer(t, store)
	ownerCookie, ownerCSRF := login(owner.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	release, ok := runtimecatalog.Find("php-8.5.13")
	if !ok {
		t.Fatal("required PHP runtime fixture is missing")
	}
	base := "/php/runtime/" + release.ID + "/session-policy"
	policy := DefaultPHPSessionPolicy(release)
	change := PHPSessionPolicyChange{ExpectedRevision: policy.Revision, LifetimeSeconds: 7200, CollectionPct: 0}
	body, err := json.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1"+base || r.URL.RawQuery != "" {
			t.Fatalf("executor observed a different runtime: %s", r.URL)
		}
		if r.Method == http.MethodPut {
			var actual PHPSessionPolicyChange
			if json.NewDecoder(r.Body).Decode(&actual) != nil || actual != change {
				t.Fatal("executor did not observe the confirmed fields")
			}
			policy.LifetimeSeconds, policy.CollectionPct = 7200, 0
			policy.Revision = Hash("saved-session-policy")
		}
		data, _ := json.Marshal(policy)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		if w := request(method, "/api"+base, string(body), delegateCookie, delegateCSRF); w.Code != http.StatusForbidden || calls != 0 {
			t.Fatalf("delegated user reached global PHP session control: %d", w.Code)
		}
	}
	w := request(http.MethodGet, "/api"+base, "", ownerCookie, ownerCSRF)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("could not verify original version session policy")
	}
	w = request(http.MethodPut, "/api"+base, string(body), ownerCookie, ownerCSRF)
	var got PHPSessionPolicy
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != policy || calls != 2 {
		t.Fatalf("authorized PHP session update did not verify the saved record: %d %s", w.Code, w.Body.String())
	}
	policy.ReleaseID = "php-8.4.28"
	if w := request(http.MethodGet, "/api"+base, "", ownerCookie, ownerCSRF); w.Code != http.StatusConflict {
		t.Fatal("a foreign version's policy was displayed as the selected runtime", w.Code)
	}
}
