package core

import (
	"encoding/json"
	"strings"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestRegistryInstallBindRetainsExactSignedPendingAndRefusesForeignIdentity(t *testing.T) {
	for _, field := range []string{"exact", "app", "scope", "version", "digest", "target", "provider"} {
		t.Run(field, func(t *testing.T) {
			s := testStore(t)
			item := appcatalog.CatalogItem{ID: "load-balance", Target: "load-balance", Provider: "panel-module", Version: SoftwareImplementationVersion("load-balance"), SHA256: strings.Repeat("a", 64)}
			in := registryInstallInput{ExpectedVersion: item.Version, ExpectedSHA256: item.SHA256}
			job, actor, key := ID(), ID(), "owned-pending-binding"
			payload, _ := json.Marshal(softwareActionPayload{Version: item.Version})
			if _, err := s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at) VALUES(?,?,'software_install','queued',?,?,?,?)`, job, item.Target, string(payload), key, Now(), Now()); err != nil {
				t.Fatal(err)
			}
			prior, scope := item, item.Target
			switch field {
			case "app":
				prior.ID = "other"
			case "scope":
				scope = "other"
			case "version":
				prior.Version = "99.0.0"
			case "digest":
				prior.SHA256 = strings.Repeat("b", 64)
			case "target":
				prior.Target = "other"
			case "provider":
				prior.Provider = "runtime"
			}
			if err := s.trackRegistryJob(prior, scope, job); err != nil {
				t.Fatal(err)
			}
			tx, err := s.DB.Begin()
			if err != nil {
				t.Fatal(err)
			}
			err = s.bindRegistryInstall(item, item.Target, key, actor, in)(tx, job, false)
			if field == "exact" {
				if err != nil {
					tx.Rollback()
					t.Fatal("exact signed queue receipt inserted twice", err)
				}
				if err = tx.Commit(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil {
					tx.Rollback()
					t.Fatal("foreign pending identity adopted", field)
				}
				if err = tx.Rollback(); err != nil {
					t.Fatal(err)
				}
			}
			if err = matchRegistryJob(s.DB, prior, scope, job); err != nil {
				t.Fatal(err)
			}
			var requests, pending int
			if err = s.DB.QueryRow(`SELECT (SELECT count(*) FROM app_registry_install_requests),(SELECT count(*) FROM app_registry_pending)`).Scan(&requests, &pending); err != nil {
				t.Fatal(err)
			}
			want := 0
			if field == "exact" {
				want = 1
			}
			if requests != want || pending != 1 {
				t.Fatal("binding was not atomic or original receipt replaced", requests, pending)
			}
		})
	}
}
