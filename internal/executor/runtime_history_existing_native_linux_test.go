//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// Read the already completed M357 evidence through actual GET handlers. The
// service binds that existing ledger/cache read-only; no start/retry POST or
// compiler is involved, and the original experiment is never replayed.
func TestRuntimeHistoryExistingNativeReadOnlyHandlers(t *testing.T) {
	if os.Getenv("PANEL_QA_EXISTING_RUNTIME_HISTORY") != "1" {
		t.Skip("explicit existing private read-only evidence environment required")
	}
	const base = "/var/lib/panel-m333-qa/m357-native-build"
	const job = "35700000000000000000000000000001"
	const output = "/var/lib/panel-m333-qa/m359-history-evidence/actual-history.json"
	actual, err := os.Stat(installState)
	want, wantErr := os.Stat(base + "/installs")
	if os.Geteuid() != 0 || err != nil || wantErr != nil || !os.SameFile(actual, want) {
		t.Fatal("not the original private ledger", err, wantErr)
	}
	before, err := os.ReadFile(installPath(job))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	runtimeRoutes(mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	w := get("/v1/runtimes/jobs/" + job + "/attempts")
	var history []runtimeAttemptHistoryRow
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &history) != nil || len(history) != 4 || !history[0].Current || history[0].State != "succeeded" {
		t.Fatal("original four attempts not returned", w.Code, w.Body.String())
	}
	logs := map[string]map[string]string{}
	for _, row := range history {
		key := row.AttemptID
		if key == "" {
			key = "legacy"
		}
		w = get("/v1/runtimes/jobs/" + job + "/log?attempt=" + key)
		var log map[string]string
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &log) != nil || log["content"] == "" {
			t.Fatal("original attempt log unavailable", key, w.Code, w.Body.String())
		}
		logs[key] = log
	}
	if len(logs) != 4 || logs["legacy"]["content"] != "original legacy log\n" {
		t.Fatal("legacy log changed or not separately addressed")
	}
	for _, query := range []string{"bad", "35700000000000000000000000000099", "..%2Flegacy"} {
		if w := get("/v1/runtimes/jobs/" + job + "/log?attempt=" + query); w.Code == 200 {
			t.Fatal("unknown attempt returned another log", query)
		}
	}
	after, err := os.ReadFile(installPath(job))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("GET mutated the original completion record", err)
	}
	proof := map[string]any{"job_id": job, "history": history, "logs": logs, "actual_GET_calls": 8, "original_current_record_unchanged": true, "Core_API_or_installed_UI_acceptance": false, "original_build_replayed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	t.Log("8 actual read-only GETs; original four histories/logs retained, no original worker replay")
}
