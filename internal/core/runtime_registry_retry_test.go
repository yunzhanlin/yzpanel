package core

import (
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func failedRegistryRuntimeFixture(t *testing.T, s *Store) (appcatalog.CatalogItem, registryInstallInput, string, string, string) {
	t.Helper()
	actor, key := ID(), ID()
	item := appcatalog.CatalogItem{ID: "apache", Provider: "runtime", Target: runtimecatalog.Apache[0].ID, Version: "1.0.0", SHA256: strings.Repeat("a", 64)}
	in := registryInstallInput{ExpectedVersion: item.Version, ExpectedSHA256: item.SHA256}
	job, err := s.queueInstallBound(item.Target, key, "admin", s.bindRegistryInstall(item, item.Target, key, actor, in))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`UPDATE runtime_jobs SET state='failed',error='original failed attempt' WHERE id=?`, job); err != nil {
		t.Fatal(err)
	}
	if err = (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = s.DB.QueryRow(`SELECT count(*) FROM app_registry_pending WHERE job_id=?`, job).Scan(&count); err != nil || count != 0 {
		t.Fatal("fixture did not reproduce reconciled failed attempt", count, err)
	}
	return item, in, actor, key, job
}

func TestRegistryRuntimeExplicitRetryRestoresOriginalPendingReceipt(t *testing.T) {
	s := testStore(t)
	item, in, actor, key, job := failedRegistryRuntimeFixture(t, s)
	before, found, err := s.registryInstallReplay(item.ID, actor, key, in)
	if err != nil || !found {
		t.Fatal(before, found, err)
	}
	if err = s.RetryRuntime(job, "explicit-admin"); err != nil {
		t.Fatal(err)
	}
	if err = matchRegistryJob(s.DB, item, item.Target, job); err != nil {
		t.Fatal("retry lost original signed application package", err)
	}
	if receipts, err := s.registryReceipts(); err != nil || len(receipts) != 0 {
		t.Fatal("authorization was mistaken for installation", receipts, err)
	}
	j, err := s.nextRuntimeInstallJob()
	if err != nil || j.ID != job {
		t.Fatal(j, err)
	}
	if retry, err := s.takeRuntimeNativeRetry(j); err != nil || !retry {
		t.Fatal("explicit one-shot retry unavailable", retry, err)
	}
	if _, err = s.DB.Exec(`UPDATE runtime_jobs SET state='succeeded' WHERE id=?`, job); err != nil {
		t.Fatal(err)
	}
	if err = (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
		t.Fatal(err)
	}
	receipts, err := s.registryReceipts()
	r := receipts[item.ID+":"+item.Target]
	if err != nil || r.Version != item.Version || r.SHA256 != item.SHA256 || r.Target != item.Target {
		t.Fatal("successful retry not reflected in original package receipt", r, err)
	}
	after, found, err := s.registryInstallReplay(item.ID, actor, key, in)
	if err != nil || !found || !reflect.DeepEqual(before, after) {
		t.Fatal("explicit retry changed original immutable identity", before, after, err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.nextRuntimeInstallJob(); err == nil {
		t.Fatal("terminal receipt was automatically redispatched")
	}
}

func TestRegistryRuntimeRetryRejectsChangedBindingAtomically(t *testing.T) {
	for name, change := range map[string]string{
		"payload":        `UPDATE runtime_jobs SET payload='{}' WHERE id=?`,
		"target":         `UPDATE app_registry_install_requests SET target='changed-runtime' WHERE job_id=?`,
		"scope":          `UPDATE app_registry_install_requests SET scope='changed-runtime' WHERE job_id=?`,
		"provider":       `UPDATE app_registry_install_requests SET provider='panel-module' WHERE job_id=?`,
		"job-key":        `UPDATE runtime_jobs SET idempotency_key='other-preserved-key' WHERE id=?`,
		"version":        `UPDATE app_registry_install_requests SET version='invalid version' WHERE job_id=?`,
		"package-digest": `UPDATE app_registry_install_requests SET sha256='invalid' WHERE job_id=?`,
		"request-digest": `UPDATE app_registry_install_requests SET request_sha256='invalid' WHERE job_id=?`,
		"payload-digest": `UPDATE app_registry_install_requests SET job_payload_sha256='invalid' WHERE job_id=?`,
		"actor":          `UPDATE app_registry_install_requests SET actor_id='invalid' WHERE job_id=?`,
	} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			_, _, _, _, job := failedRegistryRuntimeFixture(t, s)
			if _, err := s.DB.Exec(change, job); err != nil {
				t.Fatal(err)
			}
			if err := s.RetryRuntime(job, "explicit-admin"); err == nil {
				t.Fatal("changed signed binding accepted")
			}
			var state, detail string
			if err := s.DB.QueryRow(`SELECT state,error FROM runtime_jobs WHERE id=?`, job).Scan(&state, &detail); err != nil || state != "failed" || detail != "original failed attempt" {
				t.Fatal("rejected retry changed original failure", state, detail, err)
			}
			for _, table := range []string{"runtime_native_retry_grants", "runtime_native_retry_attempts", "app_registry_pending", "app_registry_receipts"} {
				var n int
				if err := s.DB.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
					t.Fatal("rejected retry committed state", table, n, err)
				}
			}
		})
	}
}

func TestRegistryRuntimeRetryPreservesConflictingPending(t *testing.T) {
	s := testStore(t)
	item, _, _, _, job := failedRegistryRuntimeFixture(t, s)
	conflict := item
	conflict.SHA256 = strings.Repeat("b", 64)
	if err := trackRegistryJobAt(s.DB, conflict, item.Target, job); err != nil {
		t.Fatal(err)
	}
	if err := s.RetryRuntime(job, "explicit-admin"); err == nil {
		t.Fatal("conflicting receipt was adopted")
	}
	if err := matchRegistryJob(s.DB, conflict, item.Target, job); err != nil {
		t.Fatal("conflicting evidence was overwritten", err)
	}
}

func TestRegistryRuntimeReplayDoesNotRestorePendingOrRetry(t *testing.T) {
	s := testStore(t)
	item, in, actor, key, job := failedRegistryRuntimeFixture(t, s)
	for range 2 {
		if old, found, err := s.registryInstallReplay(item.ID, actor, key, in); err != nil || !found || old.JobID != job {
			t.Fatal(old, found, err)
		}
		if err := (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"runtime_native_retry_grants", "runtime_native_retry_attempts", "app_registry_pending", "app_registry_receipts"} {
		var n int
		if err := s.DB.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
			t.Fatal("read or replay changed retry/receipt state", table, n, err)
		}
	}
}

func TestRegistryRuntimeExplicitRetryBindingSurvivesStoreReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	item, _, _, _, job := failedRegistryRuntimeFixture(t, s)
	if err = s.RetryRuntime(job, "explicit-admin"); err != nil {
		s.DB.Close()
		t.Fatal(err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	if err = matchRegistryJob(s.DB, item, item.Target, job); err != nil {
		t.Fatal("reopen lost retry's original signed pending record", err)
	}
	j, err := s.nextRuntimeInstallJob()
	if err != nil || j.ID != job {
		t.Fatal(j, err)
	}
	if retry, err := s.takeRuntimeNativeRetry(j); err != nil || !retry {
		t.Fatal("reopen lost the single explicit retry", retry, err)
	}
	if retry, err := s.takeRuntimeNativeRetry(j); err != nil || retry {
		t.Fatal("reopen duplicated retry authority", retry, err)
	}
}
