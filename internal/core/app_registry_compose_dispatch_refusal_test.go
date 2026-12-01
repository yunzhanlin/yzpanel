package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegistryInstallComposeDispatchRefusalRetainsOriginalIdentity(t *testing.T) {
	for _, matched := range []bool{true, false} {
		name := "different-operation"
		if matched {
			name = "exact-operation"
		}
		t.Run(name, func(t *testing.T) {
			store := testStore(t)
			catalog, item := installSignedCatalog(t, "memcached", "compose", "memcached-cache")
			actor := identity{ID: ID(), Username: "admin"}
			input := registryInstallInput{ExpectedVersion: item.Version, ExpectedSHA256: item.SHA256}
			const key = "compose-guard-test"
			var original DockerProjectRequest
			posts := 0
			executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					if matched {
						t.Error("confirmed refusal must not query the executor again", r.URL.Path)
					}
					http.NotFound(w, r)
					return
				}
				posts++
				if r.URL.Path != "/v1/docker/projects/jobs" || json.NewDecoder(r.Body).Decode(&original) != nil {
					t.Error("invalid original submission", r.URL.Path)
				}
				job := original.JobID
				if !matched {
					job = ID()
				}
				w.WriteHeader(http.StatusConflict)
				json.NewEncoder(w).Encode(map[string]string{
					"error": "executor guard refused", "code": ComposeDispatchRefusedCode, "operation_id": job,
				})
			})
			server := &Server{Store: store, AppCatalog: catalog, Executor: executor, Config: Config{DataDir: t.TempDir()}}
			expectedHTTP, expectedState, pending := http.StatusServiceUnavailable, "unknown", 1
			if matched {
				expectedHTTP, expectedState, pending = http.StatusConflict, "not_dispatched", 0
			}
			for turn := 0; turn < 2; turn++ {
				response := installReplayHTTP(server, item.ID, key, actor, input)
				if response.Code != expectedHTTP {
					t.Fatal(response.Code, response.Body.String())
				}
				var body map[string]string
				if json.Unmarshal(response.Body.Bytes(), &body) != nil ||
					body["job_id"] != original.JobID || body["project_id"] != original.ProjectID {
					t.Fatal("original identity changed", response.Body.String())
				}
				if matched && body["state"] != expectedState {
					t.Fatal("definitive refusal lost on replay", body)
				}
				server.AppCatalog = nil
			}
			request := httptest.NewRequest(http.MethodGet, "/api/app-registry/"+item.ID+"/requests/"+key, nil)
			request.SetPathValue("id", item.ID)
			request.SetPathValue("key", key)
			response := httptest.NewRecorder()
			server.registryRequestStatus(response, request, actor)
			var status registryRequestOutcome
			if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &status) != nil ||
				status.JobID != original.JobID || status.State != expectedState || status.StateKnown != matched {
				t.Fatal(response.Code, response.Body.String())
			}
			var requests, pendingRows, receipts int
			if err := store.DB.QueryRow(`SELECT (SELECT count(*) FROM app_registry_install_requests),
				(SELECT count(*) FROM app_registry_pending),(SELECT count(*) FROM app_registry_receipts)`).
				Scan(&requests, &pendingRows, &receipts); err != nil || posts != 1 ||
				requests != 1 || pendingRows != pending || receipts != 0 {
				t.Fatal("original binding, pending or receipt state changed", err, posts, requests, pendingRows, receipts)
			}
		})
	}
}
