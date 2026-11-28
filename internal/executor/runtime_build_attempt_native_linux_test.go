//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each stage uses the actual handlers and actual owned PID1 worker. The
// external coordinator observes/kills the original compiler, and only then
// invokes the next explicit stage. No synthetic success or compiled output.
func TestRuntimeBuildAttemptNativeStagedInstallAndReconciliation(t *testing.T) {
	if os.Getenv("PANEL_QA_RUNTIME_BUILD_ATTEMPT_NATIVE") != "1" {
		t.Skip("explicit private real native-build environment required")
	}
	const base = "/var/lib/panel-m333-qa/m357-native-build"
	var config struct{ JobID, First, Second, Third string }
	data, err := os.ReadFile(base + "/cases.json")
	if err != nil || json.Unmarshal(data, &config) != nil || !core.ValidID(config.JobID) || !core.ValidID(config.First) || !core.ValidID(config.Second) || !core.ValidID(config.Third) {
		t.Fatal("complete original fixture identity missing", err)
	}
	st, err := os.Stat(installState)
	private, privateErr := os.Stat(base + "/installs")
	if err != nil || privateErr != nil || !os.SameFile(st, private) || os.Geteuid() != 0 {
		t.Fatal("not the private mounted ledger", err, privateErr)
	}
	release, _ := runtimecatalog.Find("nginx-1.30.6")
	mux := http.NewServeMux()
	runtimeRoutes(mux)
	post := func(attempt string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"job_id": config.JobID, "release_id": release.ID, "attempt_id": attempt, "retry": true})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/runtimes/install", strings.NewReader(string(body))))
		return w
	}
	get := func(suffix string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/runtimes/jobs/"+config.JobID+suffix, nil))
		return w
	}
	stage := os.Getenv("PANEL_QA_RUNTIME_BUILD_STAGE")
	proof := map[string]any{"stage": stage, "actual_handler_calls": true, "runtime_installed_on_original_host": false, "full_P0_passed": false}
	switch stage {
	case "start":
		w := post(config.First)
		var queued InstallStatus
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &queued) != nil || queued.AttemptID != config.First || queued.State != "queued" {
			t.Fatal("first real attempt not dispatched", w.Code, w.Body.String())
		}
		proof["original_attempt_dispatched"] = config.First
	case "retry":
		before, err := os.ReadFile(installPath(config.JobID))
		if err != nil {
			t.Fatal(err)
		}
		w := get("")
		var observed InstallStatus
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &observed) != nil || observed.AttemptID != config.First || observed.State != "failed" {
			t.Fatal("real interrupted attempt not observed", w.Code, w.Body.String())
		}
		w = post(config.First)
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &observed) != nil || observed.State != "failed" {
			t.Fatal("same stopped attempt was replayed", w.Code, w.Body.String())
		}
		after, err := os.ReadFile(installPath(config.JobID))
		if err != nil || string(before) != string(after) {
			t.Fatal("observation changed original native record", err)
		}
		first, err := runtimeAttemptPaths(InstallStatus{JobID: config.JobID, AttemptID: config.First, ReleaseID: release.ID})
		if err != nil {
			t.Fatal(err)
		}
		entry, err := os.Stat(first.Root)
		if err != nil || entry.Mode() != os.ModeDir|0700 {
			t.Fatal("PID1 stop did not seal the interrupted tree", err)
		}
		if _, err = os.Stat(filepath.Join(first.Root, "sealed.json")); err != nil {
			t.Fatal("original stop-post proof missing", err)
		}
		w = post(config.Second)
		var queued InstallStatus
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &queued) != nil || queued.AttemptID != config.Second || queued.PreviousAttemptID != config.First || queued.State != "queued" {
			t.Fatal("explicit second attempt not dispatched", w.Code, w.Body.String())
		}
		proof["interrupted_record_not_overwritten"] = true
		proof["stop_post_sealed_wrapper"] = true
		proof["explicit_second_attempt_dispatched"] = config.Second
	case "completed":
		before, err := readInstall(config.JobID)
		if err != nil || before.AttemptID != config.Second || before.State != "succeeded" {
			t.Fatal("real source install did not finish", before, err)
		}
		raw, err := os.ReadFile(installPath(config.JobID))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if err = verifyRuntimeVersion(context.Background(), release); err != nil {
			t.Fatal(err)
		}
		manifest, err := LoadRuntime(release.ID)
		if err != nil || manifest.CompilerCollection != nativeCompilerCollectionContract {
			t.Fatal("actual manifest/compiler witness absent", manifest, err)
		}
		second, err := runtimeAttemptPaths(before)
		if err != nil {
			t.Fatal(err)
		}
		first, err := runtimeAttemptPaths(InstallStatus{JobID: config.JobID, AttemptID: config.First, ReleaseID: release.ID})
		if err != nil {
			t.Fatal(err)
		}
		for _, attempt := range []runtimeBuildAttempt{first, second} {
			entry, err := os.Stat(attempt.Root)
			if err != nil || entry.Mode() != os.ModeDir|0700 {
				t.Fatal("attempt not sealed", attempt.ID, err)
			}
			if ok, err := runtimeAttemptArchiveMatches(context.Background(), attempt.Archive, release.SHA256, runtimeSourceMaxBytes); err != nil || !ok {
				t.Fatal("official archive not retained exactly", attempt.ID, err)
			}
			if _, err = os.Stat(filepath.Join(attempt.Work, "nginx-1.30.6", "objs", "src", "core", "nginx.o")); err != nil {
				t.Fatal("actual compiled object not retained", attempt.ID, err)
			}
			for _, parent := range []string{runtimeAttemptCache, filepath.Dir(filepath.Dir(attempt.Root)), filepath.Dir(attempt.Root)} {
				entry, err := os.Stat(parent)
				if err != nil || entry.Mode() != os.ModeDir|0755 {
					t.Fatal("sealed-wrapper denial confounded by private parent", parent, err)
				}
			}
			if _, err := RunCommand(context.Background(), "/usr/sbin/runuser", "-u", "panel-build", "--", "/usr/bin/test", "-w", attempt.Work); err == nil {
				t.Fatal("shared build account can mutate sealed historical output", attempt.ID)
			}
		}
		p1, _ := os.Stat(first.Archive)
		p2, _ := os.Stat(second.Archive)
		if os.SameFile(p1, p2) {
			t.Fatal("attempt archives share mutable inode")
		}
		w := get("/log?attempt=" + config.First)
		var oldLog map[string]string
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &oldLog) != nil || oldLog["path"] != first.Log || oldLog["content"] == "" {
			t.Fatal("historical log not readable", w.Code, w.Body.String())
		}
		worker := runtimeInstallUnitName(config.JobID, release.ID)
		unitBefore, err := RunCommand(context.Background(), "/usr/bin/systemctl", "show", worker, "-p", "MainPID,ExecMainStartTimestampMonotonic,Job")
		if err != nil {
			t.Fatal(err)
		}
		w = post(config.Third)
		var resolved InstallStatus
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &resolved) != nil || resolved.AttemptID != config.Third || resolved.State != "succeeded" || resolved.PreviousAttemptID != config.Second || resolved.PreviousRecordSHA != hex.EncodeToString(sum[:]) || resolved.Verification == nil || resolved.Verification.Contract != runtimeReconcileContract {
			t.Fatal("successful no-op reconciliation not bound to new intent", w.Code, w.Body.String())
		}
		for repeat := 0; repeat < 2; repeat++ {
			if w := post(config.Third); w.Code != 202 {
				t.Fatal("replayed no-op failed", w.Code, w.Body.String())
			}
		}
		unitAfter, err := RunCommand(context.Background(), "/usr/bin/systemctl", "show", worker, "-p", "MainPID,ExecMainStartTimestampMonotonic,Job")
		if err != nil || unitBefore != unitAfter {
			t.Fatal("successful reconciliation started another compiler", err, unitBefore, unitAfter)
		}
		w = get("/attempts")
		var history []runtimeAttemptHistoryRow
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &history) != nil || len(history) != 4 {
			t.Fatal("all original attempts not available", w.Code, w.Body.String())
		}
		ids := map[string]bool{}
		for _, row := range history {
			ids[row.AttemptID] = true
			if !runtimeSourceDigestValid(row.RawSHA) {
				t.Fatal("history digest missing")
			}
		}
		for _, id := range []string{"", config.First, config.Second, config.Third} {
			if !ids[id] {
				t.Fatal("history attempt missing", id)
			}
		}
		w = get("/log?attempt=" + config.First)
		var afterLog map[string]string
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &afterLog) != nil || afterLog["content"] != oldLog["content"] {
			t.Fatal("old log changed during no-op acknowledgement")
		}
		w = get("/log?attempt=legacy")
		var legacy map[string]string
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &legacy) != nil || !strings.Contains(legacy["content"], "original legacy log") {
			t.Fatal("legacy log not preserved", w.Code, w.Body.String())
		}
		proof["full_private_Nginx_source_install"] = true
		proof["official_archive_copies_distinct"] = true
		proof["actual_object_files_and_both_work_trees_retained"] = true
		proof["historical_and_legacy_logs_available"] = true
		proof["history_count"] = len(history)
		proof["successful_reconciliation_no_new_worker"] = true
		proof["verification"] = resolved.Verification
	default:
		t.Fatal("unknown explicit test stage", stage)
	}
	encoded, _ := json.MarshalIndent(proof, "", "  ")
	if err := atomicWrite(base+"/proof-"+stage+".json", encoded, 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("NATIVE_ATTEMPT_STAGE_PASSED", stage)
}
