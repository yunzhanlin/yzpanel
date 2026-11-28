package core

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecoveryProgressReadOnlyCapabilityAndExpiry(t *testing.T) {
	id, token := ID(), strings.Repeat("a", 64)
	v := RecoveryRunStatus{ID: id, State: "running", UpdatedAt: Now(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), EntryPaths: []string{"/12345678ab/"}, Phases: []RecoveryRunPhase{{Name: "web", State: "running"}}}
	reads := 0
	h := RecoveryProgressHandler(func(_ context.Context, gotID, gotToken string) (RecoveryRunStatus, error) {
		reads++
		if gotID != id || gotToken != token {
			return RecoveryRunStatus{}, errors.New("denied")
		}
		return v, nil
	})
	for _, c := range []struct {
		method, path string
		want         int
	}{{"GET", "/api/recovery-progress/" + id + "/" + token, 200}, {"GET", "/_recovery/" + id + "/" + token, 200}, {"GET", "/api/recovery-progress/" + id + "/" + strings.Repeat("b", 64), 404}, {"POST", "/api/recovery-progress/" + id + "/" + token, 404}, {"GET", "/api/login", 404}, {"GET", "/api/recovery-progress/" + id + "/" + token + "?extra=1", 404}} {
		r := httptest.NewRequest(c.method, c.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Fatal(c, w.Code, w.Body.String())
		}
		if c.want == 200 {
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || len(w.Result().Cookies()) != 0 {
				t.Fatal("progress cached or created authentication state")
			}
		}
		if strings.Contains(c.path, "/_recovery/") && c.want == 200 {
			if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'sha256-") {
				t.Fatal("missing bounded inline-script policy")
			}
		}
	}
	if reads != 3 {
		t.Fatal("invalid methods/queries reached progress reader", reads)
	}
	v.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/recovery-progress/"+id+"/"+token, nil))
	if w.Code != 404 {
		t.Fatal("expired status exposed")
	}
}

func TestRecoveryProgressProjectionRejectsForeignPathsAndUnboundedPhases(t *testing.T) {
	v := RecoveryRunStatus{ID: ID(), State: "queued", UpdatedAt: Now(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), EntryPaths: []string{"/12345678ab/"}}
	if !ValidRecoveryRunStatus(v) {
		t.Fatal(v)
	}
	for _, path := range []string{"https://foreign.invalid/", "//foreign.invalid/", "/../../", "/wrong-long-entry-name/"} {
		x := v
		x.EntryPaths = []string{path}
		if ValidRecoveryRunStatus(x) {
			t.Fatal("foreign progress path accepted", path)
		}
	}
	x := v
	x.Phases = make([]RecoveryRunPhase, 17)
	if ValidRecoveryRunStatus(x) {
		t.Fatal("unbounded phases")
	}
	x = v
	x.Error = strings.Repeat("x", 201)
	if ValidRecoveryRunStatus(x) {
		t.Fatal("unbounded diagnostic")
	}
}
