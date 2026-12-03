package core

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestIntrusionOriginalJobReconcilesWithoutSecondDispatch(t *testing.T) {
	for _, tc := range []struct {
		name, observation, state    string
		signed, interrupted, legacy bool
		posts                       int
		rejection                   string
		detail                      string
	}{
		{name: "signed-commit-after-lost-reply", observation: "committed", state: "succeeded", signed: true, posts: 1},
		{name: "signed-Core-restart-after-dispatch", observation: "committed", state: "succeeded", signed: true, interrupted: true},
		{name: "missing-after-Core-restart", state: "needs_attention", interrupted: true},
		{name: "legacy-original-absence", state: "needs_attention", legacy: true},
		{name: "older-executor-404", observation: "generic-404", state: "needs_attention"},
		{name: "written-but-pending", observation: "pending", state: "needs_attention", posts: 1},
		{name: "pending-after-executor-rejection", observation: "pending", state: "needs_attention", posts: 1, rejection: "入侵防护实际观察超过固定时间上限"},
		{name: "backend-pending-before-dispatch", observation: "backend-pending", state: "needs_attention", detail: "原防入侵后端事务尚未闭合"},
		{name: "backend-recovered-after-Core-restart", observation: "backend-recovered", state: "needs_attention", signed: true, interrupted: true, detail: "原后端防护已恢复"},
		{name: "target-recovered-does-not-commit-package", observation: "backend-target-recovered", state: "needs_attention", signed: true, interrupted: true, detail: "目标后端恢复已闭合"},
		{name: "backend-cannot-report-package-installed", observation: "backend-forged-commit", state: "needs_attention", signed: true, detail: "回执与原任务请求不符"},
		{name: "foreign-settings", observation: "mismatch", state: "needs_attention", posts: 1},
		{name: "rollback", observation: "rolled_back", state: "failed", posts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			const target = "intrusion-prevention"
			item := appcatalog.CatalogItem{ID: appcatalog.IntrusionRegistryID, Version: IntrusionAppVersion, SHA256: strings.Repeat("a", 64), Target: target, Provider: "panel-module"}
			queue := func() (string, error) {
				// The current queue requires a signed package for every new
				// installation. Legacy observation below removes only its marker.
				return s.queueSignedSecurityAction(item, "install", nil, "intrusion-original", "tester", signedSecurityRequest{})
			}
			id, err := queue()
			if err != nil {
				t.Fatal(err)
			}
			if tc.legacy {
				if _, err = s.DB.Exec(`UPDATE runtime_jobs SET payload=json_remove(payload,'$.intrusion_dispatch') WHERE id=?`, id); err != nil {
					t.Fatal(err)
				}
			}
			j, err := s.nextRuntimeControlJob()
			if err != nil || j.ID != id {
				t.Fatal(j, err)
			}
			var p softwareActionPayload
			if err = json.Unmarshal([]byte(j.Payload), &p); err != nil {
				t.Fatal(err)
			}
			settings := make(map[string]int)
			for k, v := range p.Settings {
				settings[k] = int(v.(float64))
			}
			if tc.interrupted {
				if err = s.markIntrusionDispatch(&j); err != nil {
					t.Fatal(err)
				}
				if err = s.Recover(); err != nil {
					t.Fatal(err)
				}
				j, err = s.nextRuntimeControlJob()
				if err != nil || j.ID != id {
					t.Fatal(j, err)
				}
			}
			var posts atomic.Int32
			e := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/v1/software/intrusion-prevention/install":
					posts.Add(1)
					var sent string
					if err := s.DB.QueryRow(`SELECT json_extract(payload,'$.intrusion_dispatch') FROM runtime_jobs WHERE id=?`, id).Scan(&sent); err != nil || sent != "sent" {
						t.Error("POST preceded durable dispatch", sent, err)
					}
					if tc.rejection != "" {
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": tc.rejection})
						return
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
				case r.Method == http.MethodGet && r.URL.Path == "/v1/software/intrusion-prevention/jobs/"+id:
					if tc.observation == "generic-404" {
						http.NotFound(w, r)
						return
					}
					if strings.HasPrefix(tc.observation, "backend-") {
						state := map[string]string{"backend-pending": "pending", "backend-recovered": "previous_backend_recovered", "backend-target-recovered": "target_backend_recovered", "backend-forged-commit": "committed"}[tc.observation]
						json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: state, PlanSHA256: strings.Repeat("b", 64)})
						return
					}
					if tc.observation == "" || (posts.Load() == 0 && !tc.interrupted) {
						w.WriteHeader(http.StatusNotFound)
						json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, State: "absent"})
						return
					}
					state, got := tc.observation, settings
					if state == "mismatch" {
						state, got = "committed", map[string]int{"max_retry": 99}
					}
					json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, Action: "install", Version: IntrusionAppVersion, State: state, PlanSHA256: strings.Repeat("b", 64), Settings: got})
				default:
					t.Error("unexpected method or path", r.Method, r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			})
			runRuntimeJob(context.Background(), s, e, j)
			var state, detail string
			if err = s.DB.QueryRow(`SELECT state,error FROM runtime_jobs WHERE id=?`, id).Scan(&state, &detail); err != nil || state != tc.state || posts.Load() != int32(tc.posts) {
				t.Fatal(state, detail, posts.Load(), err)
			}
			if tc.rejection != "" && !strings.Contains(detail, tc.rejection) {
				t.Fatal("pending job lost its executor rejection", detail)
			}
			if tc.detail != "" && !strings.Contains(detail, tc.detail) {
				t.Fatal("unexpected original job detail", detail)
			}
			if again, err := queue(); err != nil || again != id {
				t.Fatal("idempotency changed", again, err)
			}
			if tc.signed {
				a := &Server{Store: s, Executor: e}
				if err = a.reconcileRegistryReceipts(context.Background()); err != nil {
					t.Fatal(err)
				}
				if tc.state == "needs_attention" {
					var pending, installed int
					if err = s.DB.QueryRow(`SELECT count(*) FROM app_registry_pending WHERE job_id=?`, id).Scan(&pending); err != nil || pending != 1 {
						t.Fatal("original signed job evidence lost", pending, err)
					}
					if err = s.DB.QueryRow(`SELECT count(*) FROM app_registry_receipts WHERE app_id=? AND scope=?`, item.ID, target).Scan(&installed); err != nil || installed != 0 {
						t.Fatal("unresolved backend evidence installed a package", installed, err)
					}
					return
				}
				var version, sha string
				if err = s.DB.QueryRow(`SELECT version,sha256 FROM app_registry_receipts WHERE app_id=? AND scope=?`, item.ID, target).Scan(&version, &sha); err != nil || version != item.Version || sha != item.SHA256 {
					t.Fatal("signed package result missing", version, sha, err)
				}
			}
		})
	}
}
