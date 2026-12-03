package core

import (
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"strings"
	"testing"
)

func failedRegistryRuntimeUpdateFixture(t *testing.T, s *Store) (appcatalog.CatalogItem, string) {
	t.Helper()
	item := appcatalog.CatalogItem{ID: "apache", Provider: "runtime", Target: runtimecatalog.Apache[0].ID, Version: "1.0.0", SHA256: strings.Repeat("a", 64)}
	key := ID()
	job, err := s.queueInstallBound(item.Target, key, "admin", s.bindRegistryUpdate(item, item.Target, key, ID()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`UPDATE runtime_jobs SET state='failed',error='original failed update' WHERE id=?`, job); err != nil {
		t.Fatal(err)
	}
	if err = (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
		t.Fatal(err)
	}
	return item, job
}

func TestRegistryRuntimeUpdateRetryRetainsOriginalPendingUntilSuccess(t *testing.T) {
	s := testStore(t)
	item, job := failedRegistryRuntimeUpdateFixture(t, s)
	if err := matchRegistryJob(s.DB, item, item.Target, job); err != nil {
		t.Fatal("failure lost original signed update metadata", err)
	}
	if receipts, err := s.registryReceipts(); err != nil || len(receipts) != 0 {
		t.Fatal("failed update invented receipt", receipts, err)
	}
	if err := s.RetryRuntime(job, "explicit-admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state='succeeded' WHERE id=?`, job); err != nil {
		t.Fatal(err)
	}
	if err := (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
		t.Fatal(err)
	}
	receipts, err := s.registryReceipts()
	if r := receipts[item.ID+":"+item.Target]; err != nil || r.Version != item.Version || r.SHA256 != item.SHA256 {
		t.Fatal(r, err)
	}
}

func TestRegistryRuntimeUpdateRetryRejectsLostOrConflictingPending(t *testing.T) {
	for name, query := range map[string]string{
		"lost":   `DELETE FROM app_registry_pending WHERE job_id=?`,
		"digest": `UPDATE app_registry_pending SET sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' WHERE job_id=?`,
		"target": `UPDATE app_registry_pending SET target='unrelated-runtime' WHERE job_id=?`,
		"scope":  `UPDATE app_registry_pending SET scope='unrelated-runtime' WHERE job_id=?`,
	} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			_, job := failedRegistryRuntimeUpdateFixture(t, s)
			if _, err := s.DB.Exec(query, job); err != nil {
				t.Fatal(err)
			}
			if err := s.RetryRuntime(job, "explicit-admin"); err == nil {
				t.Fatal("unverified update metadata accepted")
			}
			var state, detail string
			if err := s.DB.QueryRow(`SELECT state,error FROM runtime_jobs WHERE id=?`, job).Scan(&state, &detail); err != nil || state != "failed" || detail != "original failed update" {
				t.Fatal("rejection erased original failure", state, detail, err)
			}
			for _, table := range []string{"runtime_native_retry_grants", "runtime_native_retry_attempts", "app_registry_receipts"} {
				var n int
				if err := s.DB.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != 0 {
					t.Fatal("rejected retry committed authority or receipt", table, n, err)
				}
			}
		})
	}
}

func TestRegistryRuntimeFailedUpdatesDoNotStarveOtherReceiptReconciliation(t *testing.T) {
	s := testStore(t)
	for range 65 {
		failedRegistryRuntimeUpdateFixture(t, s)
	}
	item, _, _, _, job := failedRegistryRuntimeFixture(t, s)
	if err := s.RetryRuntime(job, "explicit-admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state='succeeded' WHERE id=?`, job); err != nil {
		t.Fatal(err)
	}
	if err := (&Server{Store: s}).reconcileRegistryReceipts(t.Context()); err != nil {
		t.Fatal(err)
	}
	receipts, err := s.registryReceipts()
	if err != nil || receipts[item.ID+":"+item.Target].Version != item.Version {
		t.Fatal("retained failed updates filled the bounded receipt batch", receipts, err)
	}
}
