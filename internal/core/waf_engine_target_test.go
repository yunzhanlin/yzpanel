package core

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"strings"
	"testing"
)

func TestWAFEngineTargetQueueBindsOriginalRequestAcrossRetirement(t *testing.T) {
	s := testStore(t)
	target := runtimecatalog.Nginx[0]
	for _, invalid := range []string{"/usr/sbin/nginx", "../nginx", "nginx-system --help", runtimecatalog.PHP[0].ID, "nginx-999.0.0"} {
		if _, err := s.QueueWAFEngineBuildForNginx(invalid, ID(), "admin"); err == nil {
			t.Fatal("unmanaged target accepted", invalid)
		}
	}
	if _, err := s.QueueWAFEngineBuildForNginx(target.ID, "not-installed", "admin"); err == nil {
		t.Fatal("uninstalled target accepted")
	}
	if err := s.RecordInstallation(target, "amd64"); err != nil {
		t.Fatal(err)
	}
	id, err := s.QueueWAFEngineBuildForNginx(target.ID, "bound-target", "admin")
	if err != nil {
		t.Fatal(err)
	}
	refs, err := s.RuntimeReferences(target.ID)
	if err != nil || len(refs) != 1 || refs[0].Kind != "waf_engine_build" || refs[0].ID != id {
		t.Fatal("queued build did not reserve its inactive target", refs, err)
	}
	if _, err := s.QueueRuntimeLifecycle(target.ID, "retire", ID(), "admin"); err == nil {
		t.Fatal("inactive target retired while a WAF build still references it")
	}
	for _, other := range []string{"", "nginx-system", runtimecatalog.Nginx[1].ID} {
		if _, err := s.QueueWAFEngineBuildForNginx(other, "bound-target", "admin"); err == nil {
			t.Fatal("same identity rebound to another program", other)
		}
	}
	if _, err := s.QueueWAFEngineBuildForNginx("nginx-system", "parallel", "admin"); err == nil {
		t.Fatal("second long build admitted")
	}
	if _, err := s.DB.Exec(`UPDATE runtime_installations SET status='quarantined' WHERE id=?`, target.ID); err != nil {
		t.Fatal(err)
	}
	if replay, err := s.QueueWAFEngineBuildForNginx(target.ID, "bound-target", "admin"); err != nil || replay != id {
		t.Fatal("lost reply no longer returns original job after retirement", replay, err)
	}
	j, err := s.nextRuntimeInstallJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	if err := s.FinishRuntime(j, "retained original failure", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueWAFEngineBuildForNginx(target.ID, "new-after-retirement", "admin"); err == nil {
		t.Fatal("retired program admitted for new build")
	}
	if _, err := s.QueueWAFEngineBuildForNginx("nginx-system", "new-system-target", "admin"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='waf.engine.build' AND target=?`, id).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate build audit", count, err)
	}
}

func TestWAFEngineTargetRejectsRuntimeLifecycleReservation(t *testing.T) {
	for _, kind := range []string{"retire_runtime", "restore_runtime"} {
		for _, state := range []string{"queued", "running", "needs_attention"} {
			t.Run(kind+"/"+state, func(t *testing.T) {
				s := testStore(t)
				target := runtimecatalog.Nginx[0]
				if err := s.RecordInstallation(target, "amd64"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, ID(), target.ID, kind, state, ID(), Now(), Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := s.QueueWAFEngineBuildForNginx(target.ID, ID(), "admin"); err == nil {
					t.Fatal("build admitted during runtime lifecycle change")
				}
			})
		}
	}
}

func TestWAFEngineTargetWorkerBindsEveryReplyAndRejectsCorruptPayloadBeforeDependencies(t *testing.T) {
	for _, tc := range []struct{ name, payload, responseTarget, want string }{
		{"bound", `{"nginx_release_id":"nginx-system"}`, "nginx-system", "succeeded"},
		{"wrong-target", `{"nginx_release_id":"nginx-system"}`, "", "needs_attention"},
		{"unknown-field", `{"nginx_release_id":"nginx-system","program":"/bin/sh"}`, "", "needs_attention"},
		{"injected-job", `{"job_id":"injected"}`, "", "needs_attention"},
		{"non-nginx", `{"nginx_release_id":"php-8.4.25"}`, "", "needs_attention"},
		{"null", `null`, "", "needs_attention"},
		{"two-values", `{} {}`, "", "needs_attention"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			id, err := s.QueueWAFEngineBuildForNginx("nginx-system", ID(), "admin")
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeInstallJob()
			if err != nil {
				t.Fatal(err)
			}
			j.Payload = tc.payload // Simulate a damaged persisted record before dispatch.
			calls := 0
			e := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				body := `{"state":"ready"}`
				if r.URL.Path == "/v1/software/nginx-waf/engine/build" {
					var in WAFEngineBuildRequest
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.JobID != id || in.NginxReleaseID != "nginx-system" {
						t.Fatal("dispatch lost fixed target", in)
					}
					data, _ := json.Marshal(WAFEngineStatus{JobID: id, NginxReleaseID: tc.responseTarget, State: "ready", BuildOnly: true, IntegrityVerified: true, ABIValidated: true})
					body = string(data)
				} else if r.URL.Path != "/v1/app-dependencies/nginx-waf" {
					t.Fatal("unexpected builder request", r.URL.Path)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			runRuntimeJob(context.Background(), s, e, j)
			var state string
			if err := s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, id).Scan(&state); err != nil || state != tc.want {
				t.Fatal("wrong terminal evidence", state, err)
			}
			valid := tc.name == "bound" || tc.name == "wrong-target"
			if valid && calls != 2 || !valid && calls != 0 {
				t.Fatal("corrupt payload reached privileged dependency/build service", calls)
			}
		})
	}
}
