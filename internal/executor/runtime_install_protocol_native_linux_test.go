//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRuntimeInstallNativeObservationAndDurableExplicitAttempts(t *testing.T) {
	if os.Getenv("PANEL_QA_RUNTIME_INSTALL_PROTOCOL_NATIVE") != "1" {
		t.Skip("explicit isolated Debian12 PID1/private-ledger fixture required")
	}
	const base = "/var/lib/panel-m333-qa/m356-native-protocol"
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || os.Geteuid() != 0 {
		t.Fatal("root fixture required", err)
	}
	for _, witness := range []string{"CapEff:\t00000000000000e5", "CapBnd:\t00000000000000e5", "NoNewPrivs:\t1"} {
		if !strings.Contains(string(status), witness) {
			t.Fatal("QA supervisor privileges changed", witness)
		}
	}
	installed, err := os.Stat(installState)
	private, privateErr := os.Stat(base + "/installs")
	if err != nil || privateErr != nil || !os.SameFile(installed, private) {
		t.Fatal("not the bound private ledger", err, privateErr)
	}
	var config struct {
		Cases                                              []struct{ ID, Want, Kind string }
		Rejected                                           []string
		RetryID, FirstAttempt, SecondAttempt, ThirdAttempt string
	}
	data, err := os.ReadFile(base + "/cases.json")
	if err != nil || json.Unmarshal(data, &config) != nil || len(config.Cases) != 8 || len(config.Rejected) != 7 || !core.ValidID(config.RetryID) {
		t.Fatal("complete fixture required", err)
	}
	mux := http.NewServeMux()
	runtimeRoutes(mux)
	post := func(id, attempt string, retry bool) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"job_id": id, "release_id": "nginx-1.30.6", "attempt_id": attempt, "retry": retry})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/runtimes/install", strings.NewReader(string(body))))
		return w
	}
	get := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/runtimes/jobs/"+id, nil))
		return w
	}
	results := []map[string]any{}
	for _, row := range config.Cases {
		before, err := os.ReadFile(installPath(row.ID))
		if err != nil {
			t.Fatal(err)
		}
		identity, _ := os.Stat(installPath(row.ID))
		for repeat := 0; repeat < 2; repeat++ {
			for _, w := range []*httptest.ResponseRecorder{get(row.ID), post(row.ID, "", true)} {
				var st InstallStatus
				if w.Code != 200 && w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.JobID != row.ID || st.State != row.Want {
					t.Fatal("actual read/resume result", row, w.Code, w.Body.String())
				}
				if row.Want == "needs_attention" && st.Error == "" {
					t.Fatal("uncertainty hidden")
				}
				if row.Kind == "oom-failed-receipt" && (!strings.Contains(st.Error, "内存不足") || !strings.Contains(st.Error, "original compiler error")) {
					t.Fatal("OOM or original compiler error lost", st)
				}
				if row.Kind == "oom" && !strings.Contains(st.Error, "内存不足") {
					t.Fatal("actual OOM not classified", st)
				}
			}
		}
		after, err := os.ReadFile(installPath(row.ID))
		afterInfo, _ := os.Stat(installPath(row.ID))
		if err != nil || string(before) != string(after) || !runtimeInstallSamePrivateFile(identity, afterInfo) {
			t.Fatal("GET/resume rewrote native receipt", row.ID, err)
		}
		results = append(results, map[string]any{"kind": row.Kind, "state": row.Want, "actual_http_read_and_legacy_resume": 4, "native_record_bytes_and_identity_preserved": true})
	}
	for _, id := range config.Rejected {
		before, err := os.Lstat(installPath(id))
		if err != nil {
			t.Fatal(err)
		}
		if w := get(id); w.Code != 503 {
			t.Fatal("unsafe native evidence admitted by GET", id, w.Code, w.Body.String())
		}
		if w := post(id, config.SecondAttempt, true); w.Code != 409 {
			t.Fatal("unsafe native evidence admitted by POST", id, w.Code, w.Body.String())
		}
		after, err := os.Lstat(installPath(id))
		if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim {
			t.Fatal("unsafe original evidence repaired or replaced", id, err)
		}
	}
	// A cancelled authoritative command is a 503 observation failure, not a
	// disk failure receipt, a success or permission to dispatch another build.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/runtimes/jobs/"+config.Cases[0].ID, nil).WithContext(ctx))
	if w.Code != 503 {
		t.Fatal("cancelled observation trusted", w.Code, w.Body.String())
	}
	old, err := os.ReadFile(installPath(config.RetryID))
	if err != nil {
		t.Fatal(err)
	}
	if w := post(config.RetryID, "", true); w.Code != 202 {
		t.Fatal("legacy resume failed", w.Code, w.Body.String())
	}
	if _, err := os.Stat(base + "/starts.jsonl"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy retry flag started another compiler", err)
	}
	w = post(config.RetryID, config.SecondAttempt, true)
	if w.Code != 202 {
		t.Fatal("explicit attempt not admitted", w.Code, w.Body.String())
	}
	waitStart := func(count int) {
		deadline := time.Now().Add(15 * time.Second)
		for {
			data, err := os.ReadFile(base + "/starts.jsonl")
			st, readErr := readInstall(config.RetryID)
			if err == nil && readErr == nil && len(strings.Fields(string(data))) == count && st.State == "running" {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("actual native attempt did not start", count, err, readErr)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	waitStart(1)
	current, err := os.ReadFile(installPath(config.RetryID))
	if err != nil {
		t.Fatal(err)
	}
	for repeat := 0; repeat < 2; repeat++ {
		if w := post(config.RetryID, config.SecondAttempt, true); w.Code != 202 {
			t.Fatal("same attempt not resumable", w.Code, w.Body.String())
		}
	}
	if w := post(config.RetryID, config.ThirdAttempt, true); w.Code != 409 {
		t.Fatal("live generation restarted", w.Code, w.Body.String())
	}
	stop := func() {
		if _, err := RunCommand(context.Background(), "/usr/bin/systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", runtimeInstallUnitName(config.RetryID, "nginx-1.30.6")); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			seen, err := observeRuntimeInstallUnit(context.Background(), config.RetryID, "nginx-1.30.6", RunCommand)
			if err == nil && seen.terminal() && seen.Result == "signal" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("actual original service did not stop", seen, err)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	stop()
	if w := post(config.RetryID, config.SecondAttempt, true); w.Code != 202 {
		t.Fatal("terminal same attempt not observed", w.Code, w.Body.String())
	}
	after, err := os.ReadFile(installPath(config.RetryID))
	if err != nil || string(current) != string(after) {
		t.Fatal("terminal response rewrote original worker record", err)
	}
	w = post(config.RetryID, config.ThirdAttempt, true)
	if w.Code != 202 {
		t.Fatal("second explicit attempt not admitted", w.Code, w.Body.String())
	}
	waitStart(2)
	stop()
	if w := post(config.RetryID, config.FirstAttempt, true); w.Code != 409 {
		t.Fatal("stale historical attempt replayed", w.Code, w.Body.String())
	}
	starts, err := os.ReadFile(base + "/starts.jsonl")
	if err != nil || len(strings.Fields(string(starts))) != 2 {
		t.Fatal("a response replay dispatched another attempt", err, string(starts))
	}
	for _, raw := range [][]byte{old, current} {
		sum := sha256.Sum256(raw)
		path := filepath.Join(installState, "retained", config.RetryID+"-"+hex.EncodeToString(sum[:])+".json")
		data, err := os.ReadFile(path)
		if err != nil || string(data) != string(raw) {
			t.Fatal("prior attempt not retained exactly", path, err)
		}
	}
	proof, _ := json.MarshalIndent(map[string]any{"passed": true, "cases": results, "rejected_records": len(config.Rejected), "actual_explicit_native_starts": 2, "actual_SIGKILL_stops": 2, "legacy_and_same_attempt_do_not_restart": true, "historical_attempt_replay_rejected": true, "exact_previous_native_receipts_retained": 2, "cancelled_read_is_503": true, "product_installed": false, "full_source_and_log_attempt_retention": false}, "", "  ")
	if err := atomicWrite(base+"/proof.json", proof, 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("NATIVE_INSTALL_OBSERVATION_AND_EXPLICIT_ATTEMPTS", len(results), len(config.Rejected))
}
