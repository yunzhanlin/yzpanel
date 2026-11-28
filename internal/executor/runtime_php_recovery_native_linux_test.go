//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Explicit fixed stages use actual Root handlers against the original private
// ledger. Never replay this stage after a lost observation; inspect its saved
// original worker/receipt instead. No Core or installed application is implied.
func TestPHPNativeRecoveryExplicitRequest(t *testing.T) {
	if os.Getenv("PANEL_QA_PHP_RECOVERY_NATIVE") != "1" {
		t.Skip("explicit existing private PHP recovery environment required")
	}
	const base = "/var/lib/panel-m333-qa/m358-native-PHP"
	const proofRoot = "/var/lib/panel-m333-qa/m360-native-PHP"
	actual, err := os.Stat(installState)
	want, wantErr := os.Stat(base + "/installs")
	if os.Geteuid() != 0 || err != nil || wantErr != nil || !os.SameFile(actual, want) {
		t.Fatal("not the preserved original private ledger", err, wantErr)
	}
	stage := os.Getenv("PANEL_QA_PHP_RECOVERY_STAGE")
	job, release, attempt, retry := "", "", "", false
	switch stage {
	case "retry83":
		job, release, attempt, retry = "35800000000000000000000000000002", "php-8.3.36", "360a0000000000000000000000000002", true
	case "start84":
		job, release, attempt = "36000000000000000000000000000003", "php-8.4.27", "360a0000000000000000000000000003"
	case "start85":
		job, release, attempt = "36000000000000000000000000000004", "php-8.5.12", "360a0000000000000000000000000004"
	case "verify82":
		job, release = "35800000000000000000000000000001", "php-8.2.35"
	default:
		t.Fatal("unknown fixed native request stage")
	}
	if _, err := os.Stat(proofRoot + "/request-" + stage + ".json"); !os.IsNotExist(err) {
		t.Fatal("original stage receipt already exists; inspect it instead of replaying", err)
	}
	proof := map[string]any{"stage": stage, "job_id": job, "release_id": release, "Core_API_or_installed_application_acceptance": false}
	var original []byte
	if retry || stage == "verify82" {
		original, err = os.ReadFile(installPath(job))
		if err != nil {
			t.Fatal(err)
		}
	} else if _, err := os.Stat(installPath(job)); !os.IsNotExist(err) {
		t.Fatal("fresh request already has an original record; inspect instead of replaying", err)
	}
	if stage == "verify82" {
		sum := sha256.Sum256(original)
		if hex.EncodeToString(sum[:]) != "f7eae9dc6a8bd88eca6616d97a9b697b7b6b4b4cfb3813003c52b9e53d2cd438" {
			t.Fatal("original PHP82 completion record changed")
		}
		r, _ := runtimecatalog.Find(release)
		verification, err := verifyExistingNativeRuntime(context.Background(), r, "")
		if err != nil || verification.Programs[r.CLI()] != "7f83bf2f8c5e2174d6bf18542385449656a819b8b707fa62849d650cdc80ec7b" || verification.Programs[r.FPM()] != "9ad37725261842a4e4daa4965a2bd81429cd9be6ffa6117759304492f3bcc8cb" {
			t.Fatal("original complete PHP82 artifact changed or cannot be verified", verification, err)
		}
		after, err := os.ReadFile(installPath(job))
		if err != nil || !bytes.Equal(original, after) {
			t.Fatal("read-only existing-runtime verification changed original success", err)
		}
		proof["verification"], proof["old_success_unchanged"], proof["compiler_started"] = verification, true, false
	} else {
		if retry {
			sum := sha256.Sum256(original)
			if hex.EncodeToString(sum[:]) != "3360d95728462bae808b6af12032cfd96e3cfb053b5c332a5688feaf27d90b13" {
				t.Fatal("original admission failure changed; no automatic replay")
			}
		}
		mux := http.NewServeMux()
		runtimeRoutes(mux)
		body, _ := json.Marshal(map[string]any{"job_id": job, "release_id": release, "attempt_id": attempt, "retry": retry})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/runtimes/install", strings.NewReader(string(body))))
		var queued InstallStatus
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &queued) != nil || queued.AttemptID != attempt || queued.State != "queued" || queued.ReleaseID != release {
			t.Fatal("one explicit fixed request was not queued", w.Code, w.Body.String())
		}
		if retry {
			preserved := filepath.Join(installState, "retained", job+"-3360d95728462bae808b6af12032cfd96e3cfb053b5c332a5688feaf27d90b13.json")
			got, err := os.ReadFile(preserved)
			if err != nil || !bytes.Equal(original, got) || queued.PreviousAttemptID != "358a0000000000000000000000000002" {
				t.Fatal("explicit retry failed to retain the exact original failure", err)
			}
			proof["original_admission_failure_retained"] = true
		}
		proof["queued"], proof["exactly_one_POST"] = queued, true
	}
	data, _ := json.MarshalIndent(proof, "", "  ")
	f, err := os.OpenFile(proofRoot+"/request-"+stage+".json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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
}
