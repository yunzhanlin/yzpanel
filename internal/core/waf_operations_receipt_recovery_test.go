package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestWAFOperationsOriginalSignedReceiptRecovery(t *testing.T) {
	for _, scenario := range []string{"committed", "pending", "wrong-attempt", "missing", "unrelated-error"} {
		t.Run(scenario, func(t *testing.T) {
			store := testStore(t)
			actor, key := ID(), "waf-operations-original-receipt"
			item := appcatalog.CatalogItem{ID: "nginx-waf", Provider: "panel-module", Target: "nginx-waf",
				Version: WAFOperationsVersion, SHA256: strings.Repeat("a", 64)}
			request := signedSecurityRequest{actorID: actor, sha256: strings.Repeat("b", 64)}
			queuedItem := item
			// Portable checks can seed the persisted request from an earlier
			// Linux process even when this process cannot admit new native jobs.
			if !NginxWAFReleaseSupported(item.Version) {
				queuedItem.Version = WAFCountryDataVersion
			}
			bind := store.bindRegistryUpdate(queuedItem, queuedItem.Target, key, actor)
			id, err := store.queueSignedSecurityActionIntegrated(queuedItem, "update", nil, key, "admin", request, false, bind)
			if err != nil {
				t.Fatal(err)
			}
			if queuedItem.Version != item.Version {
				for _, statement := range []string{
					`UPDATE runtime_jobs SET payload=json_set(payload,'$.version',?) WHERE id=?`,
					`UPDATE app_registry_pending SET version=? WHERE job_id=?`,
					`UPDATE app_registry_update_requests SET version=? WHERE job_id=?`,
				} {
					if _, err := store.DB.Exec(statement, item.Version, id); err != nil {
						t.Fatal(err)
					}
				}
			}
			originalJob, err := store.NextRuntimeJob()
			if err != nil || originalJob.ID != id {
				t.Fatalf("original job: %+v, %v", originalJob, err)
			}
			attempt, err := readNativeInstallAttempt(originalJob.Payload)
			if err != nil {
				t.Fatal(err)
			}
			detail := wafUnknownOriginalFormat
			if scenario == "unrelated-error" {
				detail = "different safety condition"
			}
			if err = store.finishWAFUpgrade(originalJob, attempt.ID, detail, []Step{{Time: Now(), Message: "原始证据"}}, true); err != nil {
				t.Fatal(err)
			}
			upstream := WAFUpgradeReceipt{JobID: id, AttemptID: attempt.ID, SourceVersion: appcatalog.CountryDataUbuntuLTSVersion,
				TargetVersion: WAFOperationsVersion, State: "committed", Operation: "metadata",
				NginxReleaseID: "nginx-system", BeforeRevision: 2, Revision: 3}
			switch scenario {
			case "pending":
				upstream.State = "pending"
			case "wrong-attempt":
				upstream.AttemptID = ID()
			}
			calls := 0
			client := &ExecutorClient{Client: &http.Client{Transport: countryWorkerTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Path != "/v1/software/nginx-waf/upgrades/"+id+"/"+attempt.ID {
					t.Fatalf("original receipt was replayed or retargeted: %s %s", r.Method, r.URL.Path)
				}
				status := http.StatusOK
				raw, _ := json.Marshal(upstream)
				if scenario == "missing" {
					status = http.StatusNotFound
					raw = []byte(`{"error":"原回执缺失"}`)
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw)), Header: make(http.Header)}, nil
			})}}
			server := &Server{Store: store, Executor: client}
			for range 2 {
				if err := server.reconcileRegistryReceipts(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			var state, persisted, history string
			if err := store.DB.QueryRow("SELECT state,payload,steps FROM runtime_jobs WHERE id=?", id).Scan(&state, &persisted, &history); err != nil {
				t.Fatal(err)
			}
			if persisted != originalJob.Payload || !strings.Contains(history, "原始证据") {
				t.Fatal("signed request or original evidence changed")
			}
			var signedVersion, digest string
			err = store.DB.QueryRow("SELECT version,sha256 FROM app_registry_receipts WHERE app_id='nginx-waf'").Scan(&signedVersion, &digest)
			if scenario == "committed" {
				if state != "succeeded" || calls != 1 || err != nil || signedVersion != WAFOperationsVersion || digest != item.SHA256 {
					t.Fatalf("original receipt did not reconcile once: %s, %d, %s, %v", state, calls, signedVersion, err)
				}
				return
			}
			if state != "needs_attention" || err == nil || scenario == "unrelated-error" && calls != 0 {
				t.Fatalf("unverified receipt changed original job: %s, %d, %v", state, calls, err)
			}
		})
	}
}
