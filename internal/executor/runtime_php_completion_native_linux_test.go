//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"

	"local/panel/internal/core"
)

func TestOwnedNativePHPCompletedReceiptReadback(t *testing.T) {
	id := os.Getenv("PANEL_QA_PHP_COMPLETED_JOB")
	if id == "" {
		t.Skip("requires an installed original PHP receipt on an owned QA machine")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("only run against an explicitly selected native QA installation")
	}
	before, err := readRuntimeInstallRecordBytes(id)
	if err != nil {
		t.Fatal(err)
	}
	status, err := readRuntimeInstallStatus(t.Context(), id, RunCommand)
	if err != nil || status.State != "succeeded" || !core.ValidID(status.AttemptID) ||
		status.ReleaseID != os.Getenv("PANEL_QA_PHP_COMPLETED_RELEASE") {
		t.Fatal("original successful receipt absent", err)
	}
	mux := http.NewServeMux()
	runtimeRoutes(mux)
	path := "/v1/runtimes/jobs/" + id + "?verify_php_attempt="
	refused := httptest.NewRecorder()
	mux.ServeHTTP(refused, httptest.NewRequest(http.MethodGet, path+core.ID(), nil))
	if refused.Code != http.StatusConflict {
		t.Fatal("incorrect attempt was not refused", refused.Code)
	}
	proven := httptest.NewRecorder()
	mux.ServeHTTP(proven, httptest.NewRequest(http.MethodGet, path+status.AttemptID, nil))
	var out struct {
		Job          string `json:"job_id"`
		Attempt      string `json:"attempt_id"`
		Release      string `json:"release_id"`
		Architecture string `json:"architecture"`
		State        string `json:"state"`
		Verified     bool   `json:"verified_installation"`
	}
	if proven.Code != http.StatusOK || json.Unmarshal(proven.Body.Bytes(), &out) != nil ||
		out.Job != id || out.Attempt != status.AttemptID || out.Release != status.ReleaseID ||
		out.State != "succeeded" || out.Architecture != runtime.GOARCH || !out.Verified {
		t.Fatal("actual CLI, FPM and completed receipt did not verify", proven.Code, proven.Body.String())
	}
	after, err := readRuntimeInstallRecordBytes(id)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("verification rewrote original receipt", err)
	}
	t.Logf("arch=%s original-job=%s exact-release=%s original-receipt-preserved=true", out.Architecture, out.Job, out.Release)
}
