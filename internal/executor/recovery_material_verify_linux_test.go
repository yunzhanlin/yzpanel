//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryCompletedMaterialVerificationRequiresExistingFiles(t *testing.T) {
	ctx := context.Background()
	base, plan := recoveryCertificateFixture(t)
	if e := verifyRecoveryCertificateFiles(ctx, base, plan); e == nil {
		t.Fatal("missing certificate adopted")
	}
	if _, e := publishRecoveryCertificates(ctx, base, plan); e != nil {
		t.Fatal(e)
	}
	if e := verifyRecoveryCertificateFiles(ctx, base, plan); e != nil {
		t.Fatal(e)
	}
	for id := range plan {
		p := filepath.Join(base, id, "key.pem")
		before, _ := os.Stat(p)
		if e := verifyRecoveryCertificateFiles(ctx, base, plan); e != nil {
			t.Fatal(e)
		}
		after, _ := os.Stat(p)
		if !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
			t.Fatal("certificate verifier rewrote material")
		}
		if e := os.Remove(p); e != nil {
			t.Fatal(e)
		}
	}
	if e := verifyRecoveryCertificateFiles(ctx, base, plan); e == nil {
		t.Fatal("removed certificate accepted")
	}
	base, _ = backupRecoveryDirectory(t)
	name := "etc/panel/restore-bindings/" + core.ID() + ".json"
	files := map[string][]byte{name: []byte("retained inert evidence")}
	m := recoveryEvidenceManifest{Format: "panel-recovery-evidence-v1", Scope: "inert-source-machine-history-not-executable-recovery", SnapshotSHA256: strings.Repeat("a", 64)}
	if e := verifyRecoveryEvidenceFiles(ctx, base, files, m); e == nil {
		t.Fatal("missing evidence adopted")
	}
	if e := publishRecoveryEvidence(ctx, base, files, m); e != nil {
		t.Fatal(e)
	}
	if e := verifyRecoveryEvidenceFiles(ctx, base, files, m); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(base, name), []byte("changed evidence"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verifyRecoveryEvidenceFiles(ctx, base, files, m); e == nil {
		t.Fatal("changed evidence accepted")
	}
}

func TestRecoverySourceQueuedJobsCannotRunOnTarget(t *testing.T) {
	v := recoveryTestSnapshot(t, "")
	p := filepath.Join(t.TempDir(), "source.db")
	store, e := core.OpenStore(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.DB.Exec(`INSERT INTO app_registry_pending(job_id,app_id,scope,version,sha256,target,provider,created_at) VALUES('old-job','old-app','old-scope','1','old-sha','old-target','old-provider','old-date')`); e != nil {
		t.Fatal(e)
	}
	if e = store.DB.Close(); e != nil {
		t.Fatal(e)
	}
	v.files["var/lib/panel/panel.db"], e = os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyRecoverySourceQuiescent(context.Background(), v); e == nil {
		t.Fatal("source-machine pending job accepted")
	}
}
