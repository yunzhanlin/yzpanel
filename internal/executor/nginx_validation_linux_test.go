//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/nginxcontrol"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNginxInspectionRealSlowCommandIsNotClippedByOrdinaryTwentySeconds(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("native command regression requires the Debian installer Python runtime")
	}
	code := "import time; time.sleep(21); print('bounded native configuration validated')"
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			return "MainPID=0\nActiveState=inactive\n", nil
		}
		if args[0] == "-v" {
			return "nginx version: nginx/1.31.8\n", nil
		}
		return RunCommand(ctx, python, "-c", code) // Old inspection still uses this 20s runner.
	})
	s.Config.RunWait = func(ctx context.Context, wait time.Duration, _ string, args ...string) (string, error) {
		if wait != nginxcontrol.Validation || len(args) != 3 || args[0] != "-t" || args[1] != "-c" {
			t.Fatal("wrong native validation request", wait, args)
		}
		return RunCommandWithTimeout(ctx, wait, python, "-c", code)
	}
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := s.inspectNginx(context.Background())
	if err != nil || out["config_check_ok"] != true || time.Since(start) < 20*time.Second || !strings.Contains(out["config_check_output"].(string), "bounded native configuration validated") {
		t.Fatalf("real slow native command clipped by ordinary window: out=%v err=%v elapsed=%v", out, err, time.Since(start))
	}
}

func TestNginxValidationKeepsEarlierDeadlineAndReportsCancellation(t *testing.T) {
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		t.Fatal("ordinary command runner used")
		return "", nil
	})
	s.Config.RunWait = func(ctx context.Context, _ time.Duration, _ string, _ ...string) (string, error) {
		<-ctx.Done()
		return "", errors.New("child terminated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := s.validateNginxFile(ctx, "/usr/sbin/nginx", "/etc/nginx/nginx.conf")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second || !strings.Contains(err.Error(), "调用期限") {
		t.Fatal("earlier caller deadline or diagnostic lost", err)
	}
}

func TestNginxValidationRejectsInvalidPlanBeforeInjectedNativeRunner(t *testing.T) {
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		t.Fatal("ordinary runner used")
		return "", nil
	})
	s.Config.RunWait = func(context.Context, time.Duration, string, ...string) (string, error) {
		t.Fatal("invalid plan reached native parser")
		return "", nil
	}
	for _, policies := range [][]nginxValidationPolicy{
		{{Scopes: -1, Version: "2.6.0"}}, {{Scopes: 1025, Version: "2.6.0"}},
		{{Scopes: 8, Version: "2.6.0-dev"}}, {{Scopes: 8}},
		{{Version: "2.5.2"}, {Version: "2.6.0"}},
	} {
		if _, err := s.validateNginxFile(context.Background(), "/usr/sbin/nginx", s.Config.NginxConf, policies...); err == nil {
			t.Fatal("malformed candidate admitted", policies)
		}
	}
}

type nginxDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *nginxDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func TestNginxSwitchResponseWindowCoversCompensationAndHonorsCaller(t *testing.T) {
	w := &nginxDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest("POST", "/v1/nginx/switch", nil)
	ctx, cancel, err := nginxSwitchRequestContext(w, r)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < nginxcontrol.Operation-time.Second || time.Until(w.deadline) < nginxcontrol.Operation+nginxcontrol.Recovery {
		t.Fatal("HTTP ended before operation and recovery", deadline, w.deadline)
	}
	short, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	ctx2, cancel2, err := nginxSwitchRequestContext(w, r.WithContext(short))
	if err != nil {
		t.Fatal(err)
	}
	defer cancel2()
	deadline, _ = ctx2.Deadline()
	if time.Until(deadline) > 50*time.Millisecond {
		t.Fatal("caller deadline expanded")
	}
}

func TestNginxSwitchRefusesUnboundedResponseTransportBeforeMutation(t *testing.T) {
	ctx, cancel, err := nginxSwitchRequestContext(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/nginx/switch", nil))
	if !errors.Is(err, http.ErrNotSupported) || ctx != nil || cancel != nil {
		t.Fatal("unsupported transport admitted a switch", ctx, err)
	}
}

func TestNginxSwitchRealHTTPResponseOutlivesOrdinaryServerWriteDeadline(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel, err := nginxSwitchRequestContext(w, r)
		if err != nil {
			http.Error(w, err.Error(), 503)
			return
		}
		defer cancel()
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"bounded_response_completed": true})
	}))
	server.Config.WriteTimeout = 20 * time.Millisecond
	server.Start()
	defer server.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	r, err := client.Post(server.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal("operation response was clipped by the ordinary server window", err)
	}
	defer r.Body.Close()
	var body map[string]bool
	if json.NewDecoder(r.Body).Decode(&body) != nil || r.StatusCode != 200 || !body["bounded_response_completed"] {
		t.Fatal("native response did not finish", r.StatusCode, body)
	}
}
