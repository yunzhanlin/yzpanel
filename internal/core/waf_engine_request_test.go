package core

import (
	"context"
	"local/panel/internal/runtimecatalog"
	"testing"
)

func TestWAFEngineLostReplyLookupIsReadOnlyAndTargetBound(t *testing.T) {
	s := testStore(t)
	target := runtimecatalog.Nginx[0]
	key := ID()
	if err := s.RecordInstallation(target, "amd64"); err != nil {
		t.Fatal(err)
	}
	before, err := s.lookupWAFEngineRequest(context.Background(), key, target.ID)
	if err != nil || before.Found {
		t.Fatal(before, err)
	}
	id, err := s.QueueWAFEngineBuildForNginx(target.ID, key, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"queued", "running", "succeeded", "failed", "needs_attention"} {
		if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state=? WHERE id=?`, state, id); err != nil {
			t.Fatal(err)
		}
		out, err := s.lookupWAFEngineRequest(context.Background(), key, target.ID)
		if err != nil || !out.Found || out.JobID != id || out.NginxReleaseID != target.ID || out.State != state {
			t.Fatal(out, err)
		}
	}
	if _, err := s.lookupWAFEngineRequest(context.Background(), key, "nginx-system"); err == nil {
		t.Fatal("lookup rebound original target")
	}
	if _, err := s.lookupWAFEngineRequest(context.Background(), key, "/usr/sbin/nginx"); err == nil {
		t.Fatal("arbitrary path accepted")
	}
	if _, err := s.DB.Exec(`UPDATE runtime_installations SET status='quarantined' WHERE id=?`, target.ID); err != nil {
		t.Fatal(err)
	}
	if out, err := s.lookupWAFEngineRequest(context.Background(), key, target.ID); err != nil || out.JobID != id {
		t.Fatal("original request lost after retirement", out, err)
	}
	var jobs, audits int
	if err := s.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='waf.engine.build' AND target=?`, id).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if jobs != 1 || audits != 1 {
		t.Fatal("lookup queued or audited another build", jobs, audits)
	}
	if _, err := s.DB.Exec(`UPDATE runtime_jobs SET payload='{}' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.lookupWAFEngineRequest(context.Background(), key, target.ID); err == nil {
		t.Fatal("damaged binding accepted")
	}
}
