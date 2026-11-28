package core

import (
	"context"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func nginxSwitchResultFixture(t *testing.T) (*Store, Job, ApplyResult) {
	t.Helper()
	s := testStore(t)
	if err := s.RecordNginxInventory("1.22.1", "amd64"); err != nil {
		t.Fatal(err)
	}
	r := runtimecatalog.Nginx[0]
	if err := s.RecordInstallation(r, "amd64"); err != nil {
		t.Fatal(err)
	}
	id, err := s.QueueNginx(r.ID, ID(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	return s, j, ApplyResult{Status: "running", Steps: []Step{{Time: Now(), Message: "actual verification"}}, Nginx: &NginxSwitchReceipt{JobID: j.ID, ReleaseID: r.ID, State: "committed", WAFEngineJobID: ID()}}
}

func nginxSwitchSelection(t *testing.T, s *Store) string {
	t.Helper()
	var id string
	if err := s.DB.QueryRow(`SELECT installation_id FROM runtime_instances WHERE id='nginx-ingress'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNginxSwitchResultRejectsUnboundOrIncompleteReceipts(t *testing.T) {
	for _, kind := range []string{"missing", "status", "job", "release", "pending", "engine", "restored", "wrong-kind"} {
		t.Run(kind, func(t *testing.T) {
			s, j, result := nginxSwitchResultFixture(t)
			before := nginxSwitchSelection(t, s)
			switch kind {
			case "missing":
				result.Nginx = nil
			case "status":
				result.Status = "stopped"
			case "job":
				result.Nginx.JobID = ID()
			case "release":
				result.Nginx.ReleaseID = "nginx-system"
			case "pending":
				result.Nginx.State = "pending"
			case "engine":
				result.Nginx.WAFEngineJobID = "../other"
			case "restored":
				result.Restored = true
			case "wrong-kind":
				j.Kind = "software_configure"
			}
			if err := s.commitNginxSwitchResult(j, result); err == nil {
				t.Fatal("unbound result accepted")
			}
			if got := nginxSwitchSelection(t, s); got != before {
				t.Fatal("untrusted receipt changed selection", got)
			}
			var state string
			s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state)
			if state != "running" {
				t.Fatal("receipt changed task", state)
			}
		})
	}
}

func TestNginxSwitchResultSelectionCompletionAndAuditAreAtomic(t *testing.T) {
	for _, failure := range []string{"", "audit", "job-update", "retired", "missing-ingress", "terminal-task"} {
		t.Run(failure, func(t *testing.T) {
			s, j, result := nginxSwitchResultFixture(t)
			before := nginxSwitchSelection(t, s)
			switch failure {
			case "audit":
				_, err := s.DB.Exec(`CREATE TRIGGER reject_switch_audit BEFORE INSERT ON audit_logs WHEN NEW.action='switch_nginx' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`)
				if err != nil {
					t.Fatal(err)
				}
			case "job-update":
				_, err := s.DB.Exec(`CREATE TRIGGER reject_switch_completion BEFORE UPDATE OF state ON runtime_jobs WHEN NEW.state='succeeded' BEGIN SELECT RAISE(ABORT,'job unavailable'); END;`)
				if err != nil {
					t.Fatal(err)
				}
			case "retired":
				if _, err := s.DB.Exec(`UPDATE runtime_installations SET status='quarantined' WHERE id=?`, j.TargetID); err != nil {
					t.Fatal(err)
				}
			case "missing-ingress":
				if _, err := s.DB.Exec(`DELETE FROM runtime_instances WHERE id='nginx-ingress'`); err != nil {
					t.Fatal(err)
				}
			case "terminal-task":
				if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state='failed' WHERE id=?`, j.ID); err != nil {
					t.Fatal(err)
				}
			}
			err := s.commitNginxSwitchResult(j, result)
			if (err == nil) != (failure == "") {
				t.Fatal("unexpected commit result", failure, err)
			}
			if failure != "missing-ingress" {
				got := nginxSwitchSelection(t, s)
				want := before
				if failure == "" {
					want = j.TargetID
				}
				if got != want {
					t.Fatal("partial selection commit", got, want)
				}
			}
			var state string
			if err := s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			want := "running"
			if failure == "" {
				want = "succeeded"
			}
			if failure == "terminal-task" {
				want = "failed"
			}
			if state != want {
				t.Fatal("partial job commit", state, want)
			}
			var n int
			s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='switch_nginx' AND target=? AND result='succeeded'`, j.TargetID).Scan(&n)
			if (n == 1) != (failure == "") {
				t.Fatal("audit not committed with selection and task", n)
			}
		})
	}
}

func TestNginxSwitchWorkerDoesNotTrustBareHTTPSuccess(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing-receipt", true: "bound-receipt"}[valid], func(t *testing.T) {
			s, j, result := nginxSwitchResultFixture(t)
			before := nginxSwitchSelection(t, s)
			if !valid {
				result.Nginx = nil
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/nginx/switch" {
					t.Errorf("unexpected executor path %s", r.URL.Path)
					http.Error(w, "unexpected", 404)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(result)
			}))
			defer server.Close()
			client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			runRuntimeJob(context.Background(), s, client, j)
			want := before
			state := "needs_attention"
			if valid {
				want = j.TargetID
				state = "succeeded"
			}
			if got := nginxSwitchSelection(t, s); got != want {
				t.Fatal("worker trusted incomplete response", got, want)
			}
			var got string
			s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&got)
			if got != state {
				t.Fatal(got, state)
			}
		})
	}
}

func TestNginxSwitchWorkerRetainsUnresolvedRootRecoveryState(t *testing.T) {
	for _, unresolved := range []bool{false, true} {
		t.Run(map[bool]string{false: "restored", true: "needs-attention"}[unresolved], func(t *testing.T) {
			s, j, _ := nginxSwitchResultFixture(t)
			before := nginxSwitchSelection(t, s)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				state := "restored"
				if unresolved {
					state = "needs_attention"
				}
				json.NewEncoder(w).Encode(map[string]any{"error": "switch interrupted", "status": state, "restored": !unresolved})
			}))
			defer server.Close()
			client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			runRuntimeJob(context.Background(), s, client, j)
			if got := nginxSwitchSelection(t, s); got != before {
				t.Fatal("failed switch changed Core selection", got)
			}
			var state string
			s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state)
			want := "failed"
			if unresolved {
				want = "needs_attention"
			}
			if state != want {
				t.Fatal("unresolved recovery hidden", state, want)
			}
		})
	}
}
