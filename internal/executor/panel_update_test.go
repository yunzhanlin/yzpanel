package executor

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPanelUpdateFixedCommandAndPrivateReceiptProjection(t *testing.T) {
	calls := 0
	s := New(Config{Run: func(_ context.Context, name string, args ...string) (string, error) {
		calls++
		if name != "/usr/bin/python3" || args[0] != "/opt/panel/current/updater/github-update.py" {
			t.Fatal(name, args)
		}
		return `{"current":"0.1.0-dev.717-m750","job":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","phase":"succeeded","release":{"version":"0.1.0-dev.718-m751"},"runner_sha256":"PRIVATE","unit":"PRIVATE"}}`, nil
	}})
	for _, path := range []string{"status", "requests/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/panel-update/"+path, nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "PRIVATE") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, body := range []string{`{"request_id":"../etc","version":"0.1.0","current":"0.1.0"}`, `{"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"0.1.0","current":"0.1.0","url":"https://evil.invalid"}`} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/panel-update", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	if calls != 2 {
		t.Fatal("invalid input reached root command", calls)
	}
}
func TestPanelUpdateDispatchBindsOriginalRequestAndVersions(t *testing.T) {
	s := New(Config{Run: func(_ context.Context, name string, args ...string) (string, error) {
		want := []string{"/opt/panel/current/updater/github-update.py", "update", "--request-id", strings.Repeat("a", 32), "--expected-version", "0.1.0-dev.718-m751", "--expected-current", "0.1.0-dev.717-m750"}
		if strings.Join(args, "|") != strings.Join(want, "|") {
			t.Fatal(args)
		}
		return `{"job":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","phase":"accepted"}}`, nil
	}})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/panel-update", strings.NewReader(`{"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"0.1.0-dev.718-m751","current":"0.1.0-dev.717-m750"}`)))
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestPanelUpdateDispatchSurvivesPeerCancellationWithinFixedBound(t *testing.T) {
	called := false
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("update used ordinary command window")
		return "", nil
	}, RunWait: func(ctx context.Context, wait time.Duration, name string, args ...string) (string, error) {
		called = true
		if ctx.Err() != nil || wait != 45*time.Second {
			t.Fatal(ctx.Err(), wait)
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 45*time.Second {
			t.Fatal("unbounded dispatch")
		}
		return `{"job":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","phase":"accepted"}}`, nil
	}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/v1/panel-update", strings.NewReader(`{"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"0.1.0-dev.720-m751","current":"0.1.0-dev.718-m751"}`)).WithContext(ctx)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if !called || w.Code != 202 {
		t.Fatal(called, w.Code)
	}
}
