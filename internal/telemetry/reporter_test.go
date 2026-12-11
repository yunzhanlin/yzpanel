package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func configuredReporter(t *testing.T, dir, endpoint string) *Reporter {
	t.Helper()
	savedVersion := ReleaseVersion
	ReleaseVersion = "v1.0.3"
	t.Cleanup(func() { ReleaseVersion = savedVersion })
	t.Setenv("YZPANEL_NO_TELEMETRY", "")
	t.Setenv("YZPANEL_TELEMETRY_URL", endpoint)
	t.Setenv("YZPANEL_TELEMETRY_KEY", "test-app")
	t.Setenv("YZPANEL_NO_TELEMETRY_HEARTBEAT", "")
	r := FromEnvironment(dir)
	if r == nil {
		t.Fatal("configured collector did not enable reports")
	}
	return r
}

func TestReportLifecycle(t *testing.T) {
	var got []report
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var event report
		if err := json.NewDecoder(req.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		if req.Method != http.MethodPost || req.Header.Get("X-Telemetry-Key") != "test-app" ||
			req.Header.Get("User-Agent") != "YZPanel/"+event.Version || req.Header.Get("Content-Type") != "application/json" {
			t.Error("incorrect request protocol")
		}
		got = append(got, event)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	dir := t.TempDir()
	r := configuredReporter(t, dir, srv.URL+"/api/v1/report")
	r.client.Transport = srv.Client().Transport
	now := time.Unix(1797078000, 0)
	event := report{Version: r.version, OS: "debian", OSVersion: "13", Arch: "amd64", InstallMethod: "github_release"}
	check := func(at time.Time, expected time.Duration) {
		t.Helper()
		delay, err := r.check(t.Context(), event, at)
		if err != nil || delay != expected {
			t.Fatalf("check = %s, %v, want %s", delay, err, expected)
		}
	}

	check(now, heartbeatInterval)
	check(now.Add(time.Hour), 23*time.Hour)

	// Reconstruct from environment and disk as a restarted panel would.
	r = FromEnvironment(dir)
	r.client.Transport = srv.Client().Transport
	event.Version = "v1.0.4"
	check(now.Add(2*time.Hour), heartbeatInterval)
	check(now.Add(25*time.Hour), time.Hour)
	check(now.Add(26*time.Hour), heartbeatInterval)
	check(now.Add(27*time.Hour), 23*time.Hour)

	if len(got) != 3 || got[0].Event != "install" || got[1].Event != "upgrade" ||
		got[1].PrevVersion != "v1.0.3" || got[1].Version != "v1.0.4" || got[2].Event != "heartbeat" {
		t.Fatalf("unexpected report lifecycle: %+v", got)
	}
	id := got[0].InstanceID
	if !uuidV4.MatchString(id) || got[1].InstanceID != id || got[2].InstanceID != id {
		t.Fatalf("instance changed across restart or upgrade: %+v", got)
	}
	for _, name := range []string{"instance.id", "telemetry-state.json"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("%s must be a 0600 regular file: %v, %v", name, info, err)
		}
	}
}

func TestDisabledAndUnconfigured(t *testing.T) {
	dir := t.TempDir()
	configuredReporter(t, dir, "https://example.invalid/api/v1/report")
	t.Setenv("YZPANEL_NO_TELEMETRY", "1")
	if r := FromEnvironment(dir); r != nil {
		t.Fatal("opt-out must suppress all reports")
	}
	t.Setenv("YZPANEL_NO_TELEMETRY", "")
	for _, endpoint := range []string{"", "http://example.invalid", "https://user@example.invalid"} {
		t.Setenv("YZPANEL_TELEMETRY_URL", endpoint)
		if r := FromEnvironment(dir); r != nil {
			t.Fatalf("unsafe or unconfigured endpoint accepted: %q", endpoint)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("disabled reporter wrote state: %v, %v", entries, err)
	}
}

func TestReleaseEndpointAndOverride(t *testing.T) {
	dir := t.TempDir()
	configuredReporter(t, dir, "https://custom.example/api/v1/report")
	savedEndpoint := ReleaseEndpoint
	ReleaseEndpoint = "https://release.example/api/v1/report"
	t.Cleanup(func() { ReleaseEndpoint = savedEndpoint })

	if r := FromEnvironment(dir); r == nil || r.endpoint != "https://custom.example/api/v1/report" {
		t.Fatal("service environment should override the release endpoint")
	}
	if err := os.Unsetenv("YZPANEL_TELEMETRY_URL"); err != nil {
		t.Fatal(err)
	}
	if r := FromEnvironment(dir); r == nil || r.endpoint != ReleaseEndpoint {
		t.Fatal("an official build should use the compiled endpoint by default")
	}
	t.Setenv("YZPANEL_NO_TELEMETRY", "1")
	if r := FromEnvironment(dir); r != nil {
		t.Fatal("opt-out must override the compiled endpoint")
	}
}

func TestTimeoutKeepsInstallPending(t *testing.T) {
	ids := make(chan string, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var event report
		if err := json.NewDecoder(req.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		ids <- event.InstanceID
		if len(ids) == 1 {
			<-req.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	dir := t.TempDir()
	r := configuredReporter(t, dir, srv.URL)
	if r.client.Timeout != 4*time.Second {
		t.Fatalf("production timeout = %s", r.client.Timeout)
	}
	r.client.Transport = srv.Client().Transport
	r.client.Timeout = 200 * time.Millisecond
	event := report{Version: r.version}
	delay, err := r.check(context.Background(), event, time.Now())
	if err == nil || delay != retryInterval {
		t.Fatalf("timeout should leave installation pending: %s, %v", delay, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "telemetry-state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed report marked as delivered: %v", err)
	}
	if _, err := r.check(t.Context(), event, time.Now().Add(retryInterval)); err != nil {
		t.Fatal(err)
	}
	first, second := <-ids, <-ids
	if first == "" || first != second {
		t.Fatalf("retry changed instance ID: %q, %q", first, second)
	}
}

func TestConcurrentInstanceInitialization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance.id")
	const count = 12
	results := make(chan string, count)
	for range count {
		go func() {
			id, err := instanceID(path)
			if err != nil {
				t.Error(err)
			}
			results <- id
		}()
	}
	first := <-results
	if !uuidV4.MatchString(first) {
		t.Fatalf("invalid UUID: %q", first)
	}
	for range count - 1 {
		if got := <-results; got != first {
			t.Fatalf("concurrent UUID changed: %q, %q", first, got)
		}
	}
}
