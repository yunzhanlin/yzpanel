package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func archiveReservationFixture(t *testing.T, s *Store, php string) SiteArchiveRestorePlan {
	t.Helper()
	p := archivePreviewFixture(t, s, php)
	p.Support = true // Test-only future capability. Current real Root is false.
	p.Site.Settings.Domains = []string{"alias-one.localhost", "alias-two.localhost"}
	b, _ := json.Marshal(p.Site.Settings)
	if _, err := s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(b), p.Site.ID); err != nil {
		t.Fatal(err)
	}
	return p
}

func reserveArchive(t *testing.T, s *Store, plan SiteArchiveRestorePlan) (Job, ApplyRequest) {
	t.Helper()
	id, err := s.queueSiteArchiveRestore(plan.Site.ID, plan.Evidence.SnapshotSHA, plan.Site.Domain, ID(), "admin", plan)
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.NextJob()
	if err != nil || j.ID != id || j.Kind != "restore_archive" {
		t.Fatal(j, err)
	}
	in, err := s.frozenSiteApply(id)
	if err != nil {
		t.Fatal(err)
	}
	return j, in
}

func reservationFingerprint(t *testing.T, s *Store) string {
	t.Helper()
	base := archivePreviewCoreFingerprint(t, s)
	var raw string
	if err := s.DB.QueryRow(`SELECT COALESCE(group_concat(attempt_id||recovery_id||target||state,''),'') FROM site_apply_acknowledgements`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return Hash(base + raw)
}

func assertArchiveReservation(t *testing.T, s *Store, j Job, in ApplyRequest, status string) {
	t.Helper()
	var slug, domain, php, instance, state string
	if err := s.DB.QueryRow(`SELECT slug,domain,php_version_id,runtime_instance_id,status FROM sites WHERE id=?`, j.SiteID).Scan(&slug, &domain, &php, &instance, &state); err != nil {
		t.Fatal(err)
	}
	if slug != in.Site.Slug || domain != in.Site.Domain || php != in.Site.PHPVersionID || instance != in.Site.RuntimeInstanceID || state != status {
		t.Fatal("reservation lost", slug, domain, php, instance, state)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM site_domains WHERE site_id=? AND source_job=?`, j.SiteID, j.ID).Scan(&n); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if err := s.DB.QueryRow(`SELECT count(*) FROM site_archives WHERE site_id=?`, j.SiteID).Scan(&n); err != nil || n != 1 {
		t.Fatal("archive source released", n, err)
	}
}

func archiveReservationReceipt(in ApplyRequest, status, state, detail string, restored bool) SiteApplyOperation {
	return SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, RequestSHA: SiteApplyRequestSHA(in), State: state, Error: detail, Result: ApplyResult{Status: status, Restored: restored, Steps: []Step{{Time: Now(), Message: "future Root receipt"}}}}
}

func TestArchiveRestoreReservationFreezesExactIdentityAndBlocksOrdinaryMutations(t *testing.T) {
	for _, kind := range []string{"static", "php"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			php := ""
			if kind == "php" {
				php = "php-8.4.25"
			}
			p := archiveReservationFixture(t, s, php)
			j, in := reserveArchive(t, s, p)
			if !validArchiveRestoreRequest(in) || !reflect.DeepEqual(in.Site, p.Site) || in.ArchiveRestore.SnapshotSHA != p.Evidence.SnapshotSHA || in.ArchiveRestore.SourceAttempt != p.Evidence.AttemptID || in.ArchiveRestore.SourceJobID != p.Evidence.JobID {
				t.Fatal("request substituted", in)
			}
			assertArchiveReservation(t, s, j, in, "restoring")
			before := reservationFingerprint(t, s)
			if _, err := s.Site(j.SiteID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("reserved archive exposed as editable site", err)
			}
			if sites, err := s.Sites(); err != nil || len(sites) != 0 {
				t.Fatal(sites, err)
			}
			if _, err := s.QueueSiteAction(j.SiteID, "enable_site", "admin"); err == nil {
				t.Fatal("ordinary toggle admitted")
			}
			if _, err := s.QueueSiteSettings(j.SiteID, in.Site.Settings, in.Site.SettingsRevision, Hash("config"), ID(), "admin"); err == nil {
				t.Fatal("ordinary settings admitted")
			}
			if _, err := s.CreateSite("other", "preview-site", ID(), "admin"); err == nil {
				t.Fatal("reserved slug admitted")
			}
			for i, d := range append([]string{p.Site.Domain}, p.Site.Settings.Domains...) {
				if _, err := s.CreateSiteAtDomain("other", []string{"other-main", "other-one", "other-two"}[i], d, ID(), "admin"); err == nil {
					t.Fatal("reserved domain admitted", d)
				}
			}
			if before != reservationFingerprint(t, s) {
				t.Fatal("failed competing mutations changed data")
			}
			frozen, err := s.freezeSiteApply(j, in)
			if err != nil || !reflect.DeepEqual(frozen, in) {
				t.Fatal("attempt regenerated", err)
			}
			if php != "" {
				refs, err := s.RuntimeReferences(php)
				if err != nil || len(refs) != 3 {
					t.Fatal("PHP refs not retained", refs, err)
				}
			}
		})
	}
}

func TestArchiveRestoreReservationRejectsChangedConditionsWithoutAnyWrite(t *testing.T) {
	for _, name := range []string{"unsupported_root", "wrong_digest", "wrong_confirmation", "missing_identity", "changed_settings", "foreign_slug", "foreign_domain", "reserved_alias", "pending_job", "pending_ACK", "php_retiring", "app_binding", "invalid_source_status", "enabled_mismatch", "static_pool_intent", "unknown_source"} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			php := ""
			if name == "php_retiring" {
				php = "php-8.4.25"
			}
			p := archiveReservationFixture(t, s, php)
			digest, confirm, id := p.Evidence.SnapshotSHA, p.Site.Domain, p.Site.ID
			switch name {
			case "unsupported_root":
				p.Support = false
			case "wrong_digest":
				digest = Hash("new snapshot")
			case "wrong_confirmation":
				confirm = "another.localhost"
			case "missing_identity":
				id = ID()
			case "changed_settings":
				p.Site.Settings.DocumentRoot = "changed"
			case "foreign_slug":
				_, err := s.CreateSite("occupy", p.Site.Slug, ID(), "admin")
				if err != nil {
					t.Fatal(err)
				}
			case "foreign_domain":
				_, err := s.CreateSiteAtDomain("occupy", "occupy-site", p.Site.Domain, ID(), "admin")
				if err != nil {
					t.Fatal(err)
				}
			case "reserved_alias":
				other, err := s.CreateSite("occupy", "occupy-site", ID(), "admin")
				if err != nil {
					t.Fatal(err)
				}
				var owner string
				if err = s.DB.QueryRow(`SELECT site_id FROM jobs WHERE id=?`, other).Scan(&owner); err != nil {
					t.Fatal(err)
				}
				if _, err = s.DB.Exec(`INSERT INTO site_domains(domain,site_id,source_job) VALUES(?,?,?)`, p.Site.Settings.Domains[0], owner, other); err != nil {
					t.Fatal(err)
				}
			case "pending_job":
				if _, err := s.DB.Exec(`INSERT INTO jobs(id,site_id,kind,state,created_at,updated_at,payload) VALUES(?,?,'archive_site','needs_attention',?,?,'{}')`, ID(), id, Now(), Now()); err != nil {
					t.Fatal(err)
				}
			case "pending_ACK":
				if _, err := s.DB.Exec(`INSERT INTO site_apply_acknowledgements(attempt_id,recovery_id,job_id,site_id,request_sha256,receipt_sha256,target,state,created_at,updated_at) VALUES(?,'',?,?,?,?,'{}','pending',?,?)`, ID(), p.Evidence.JobID, id, Hash("request"), Hash("receipt"), Now(), Now()); err != nil {
					t.Fatal(err)
				}
			case "php_retiring":
				if _, err := s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at,payload) VALUES(?,?,'retire_runtime','queued',?,?,?,'{}')`, ID(), php, ID(), Now(), Now()); err != nil {
					t.Fatal(err)
				}
			case "app_binding":
				if _, err := s.DB.Exec(`INSERT INTO app_site_bindings(site_id,project_id,host_port,created_at) VALUES(?,?,9001,?)`, id, ID(), Now()); err != nil {
					t.Fatal(err)
				}
			case "invalid_source_status":
				p.Site.Status = "archived"
			case "enabled_mismatch":
				p.Evidence.OriginalEnabled = false
			case "static_pool_intent":
				p.PoolActive = true
			case "unknown_source":
				p.Evidence.Source = "invented"
			}
			before := reservationFingerprint(t, s)
			if _, err := s.queueSiteArchiveRestore(id, digest, confirm, ID(), "admin", p); err == nil {
				t.Fatal("unsafe prepare admitted", name)
			}
			if before != reservationFingerprint(t, s) {
				t.Fatal("rejected preparation changed data")
			}
		})
	}
}

func TestArchiveRestoreReservationSubmitIsAtomicAndIdempotentAcrossReopen(t *testing.T) {
	for _, point := range []string{"job", "site", "alias", "audit"} {
		t.Run(point, func(t *testing.T) {
			s := testStore(t)
			p := archiveReservationFixture(t, s, "")
			triggers := map[string]string{
				"job":   `CREATE TRIGGER fail_prepare BEFORE INSERT ON jobs WHEN NEW.kind='restore_archive' BEGIN SELECT RAISE(ABORT,'job'); END`,
				"site":  `CREATE TRIGGER fail_prepare BEFORE UPDATE OF status ON sites WHEN NEW.status='restoring' BEGIN SELECT RAISE(ABORT,'site'); END`,
				"alias": `CREATE TRIGGER fail_prepare BEFORE INSERT ON site_domains WHEN NEW.domain='alias-two.localhost' BEGIN SELECT RAISE(ABORT,'alias'); END`,
				"audit": `CREATE TRIGGER fail_prepare BEFORE INSERT ON audit_logs WHEN NEW.action='site.restore_archive' BEGIN SELECT RAISE(ABORT,'audit'); END`}
			if _, err := s.DB.Exec(triggers[point]); err != nil {
				t.Fatal(err)
			}
			before := reservationFingerprint(t, s)
			if _, err := s.queueSiteArchiveRestore(p.Site.ID, p.Evidence.SnapshotSHA, p.Site.Domain, ID(), "admin", p); err == nil {
				t.Fatal("injected submit failure ignored")
			}
			if before != reservationFingerprint(t, s) {
				t.Fatal("partial reservation escaped rollback")
			}
		})
	}
	t.Run("reopen_same_key", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "restore.db")
		s, err := OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		p := archiveReservationFixture(t, s, "")
		key := ID()
		id, err := s.queueSiteArchiveRestore(p.Site.ID, p.Evidence.SnapshotSHA, p.Site.Domain, key, "admin", p)
		if err != nil {
			t.Fatal(err)
		}
		original, err := s.frozenSiteApply(id)
		if err != nil {
			t.Fatal(err)
		}
		before := reservationFingerprint(t, s)
		if err = s.DB.Close(); err != nil {
			t.Fatal(err)
		}
		s, err = OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.DB.Close()
		for i := 0; i < 3; i++ {
			got, err := s.queueSiteArchiveRestore(p.Site.ID, p.Evidence.SnapshotSHA, p.Site.Domain, key, "admin", SiteArchiveRestorePlan{})
			if err != nil || got != id {
				t.Fatal(got, err)
			}
		}
		if got, err := s.frozenSiteApply(id); err != nil || !reflect.DeepEqual(got, original) {
			t.Fatal(got, err)
		}
		if _, err = s.queueSiteArchiveRestore(p.Site.ID, Hash("different"), p.Site.Domain, key, "admin", p); err == nil {
			t.Fatal("same key changed source")
		}
		if before != reservationFingerprint(t, s) {
			t.Fatal("retry changed original durable intent")
		}
	})
}

func TestArchiveRestoreReservationCommitsOnlyExactTerminalReceipts(t *testing.T) {
	for _, outcome := range []string{"running", "stopped", "failed_closed", "unproven", "success_without_receipt", "failed_without_receipt", "foreign_request", "missing_alias", "foreign_alias_owner", "changed_settings", "changed_archive_identity", "stale_job_payload", "success_commit_rollback", "failed_commit_rollback"} {
		t.Run(outcome, func(t *testing.T) {
			s := testStore(t)
			p := archiveReservationFixture(t, s, "")
			if outcome == "stopped" {
				p.Site.Status = "stopped"
				p.Evidence.OriginalEnabled = false
			}
			j, in := reserveArchive(t, s, p)
			status, detail, state, restored := in.Site.Status, "", "succeeded", false
			if outcome == "failed_closed" || outcome == "failed_without_receipt" || outcome == "failed_commit_rollback" {
				status, detail, state, restored = "archived", "restore failed", "failed", true
			}
			if outcome == "unproven" {
				status, detail, state = "needs_attention", "cannot verify", "needs_attention"
			}
			v := archiveReservationReceipt(in, status, state, detail, restored)
			result := v.Result
			result.Receipt = &v
			switch outcome {
			case "success_without_receipt", "failed_without_receipt":
				result.Receipt = nil
			case "foreign_request":
				v.RequestSHA = Hash("foreign")
			case "missing_alias":
				if _, err := s.DB.Exec(`DELETE FROM site_domains WHERE site_id=? AND domain='alias-two.localhost'`, j.SiteID); err != nil {
					t.Fatal(err)
				}
			case "foreign_alias_owner":
				if _, err := s.DB.Exec(`UPDATE site_domains SET source_job=? WHERE site_id=? AND domain='alias-two.localhost'`, ID(), j.SiteID); err != nil {
					t.Fatal(err)
				}
			case "changed_settings":
				if _, err := s.DB.Exec(`UPDATE sites SET settings_revision=settings_revision+1 WHERE id=?`, j.SiteID); err != nil {
					t.Fatal(err)
				}
			case "changed_archive_identity":
				if _, err := s.DB.Exec(`UPDATE site_archives SET original_slug='foreign' WHERE site_id=?`, j.SiteID); err != nil {
					t.Fatal(err)
				}
			case "stale_job_payload":
				j.Payload = "{}"
			case "success_commit_rollback", "failed_commit_rollback":
				if _, err := s.DB.Exec(`CREATE TRIGGER fail_commit BEFORE UPDATE OF state ON jobs BEGIN SELECT RAISE(ABORT,'terminal commit'); END`); err != nil {
					t.Fatal(err)
				}
			}
			before := reservationFingerprint(t, s)
			err := s.FinishSiteApply(j, status, detail, result)
			valid := outcome == "running" || outcome == "stopped" || outcome == "failed_closed" || outcome == "unproven"
			if (err == nil) != valid {
				t.Fatal(outcome, err)
			}
			if !valid {
				if before != reservationFingerprint(t, s) {
					t.Fatal("invalid result or failed commit released protection")
				}
				return
			}
			if outcome == "unproven" {
				assertArchiveReservation(t, s, j, in, "needs_attention")
				if pending, complete := ackCounts(t, s); pending != 0 || complete != 0 {
					t.Fatal(pending, complete)
				}
				return
			}
			if pending, complete := ackCounts(t, s); pending != 1 || complete != 0 {
				t.Fatal("terminal outcome did not persist ACK", pending, complete)
			}
			if outcome == "failed_closed" {
				var n int
				if err = s.DB.QueryRow(`SELECT count(*) FROM site_archives WHERE site_id=?`, j.SiteID).Scan(&n); err != nil || n != 1 {
					t.Fatal(n, err)
				}
				if err = s.DB.QueryRow(`SELECT count(*) FROM site_domains WHERE site_id=?`, j.SiteID).Scan(&n); err != nil || n != 0 {
					t.Fatal(n, err)
				}
				var php, instance, state, slug, domain string
				if err = s.DB.QueryRow(`SELECT php_version_id,runtime_instance_id,status,slug,domain FROM sites WHERE id=?`, j.SiteID).Scan(&php, &instance, &state, &slug, &domain); err != nil || php != "" || instance != "static" || state != "archived" || slug != "archived-"+j.SiteID[:23] || domain != "archived-"+j.SiteID+".invalid" {
					t.Fatal(php, instance, state, slug, domain, err)
				}
			} else {
				site, err := s.Site(j.SiteID)
				if err != nil || site.Status != in.Site.Status || site.Domain != in.Site.Domain || !reflect.DeepEqual(site.Settings, in.Site.Settings) {
					t.Fatal(site, err)
				}
				var n int
				if err = s.DB.QueryRow(`SELECT count(*) FROM site_archives WHERE site_id=?`, j.SiteID).Scan(&n); err != nil || n != 0 {
					t.Fatal(n, err)
				}
				if err = s.DB.QueryRow(`SELECT count(*) FROM site_domains WHERE site_id=? AND source_job=''`, j.SiteID).Scan(&n); err != nil || n != 3 {
					t.Fatal(n, err)
				}
			}
		})
	}
}

func TestArchiveRestoreReservationSurvivesCoreRecoveryAndCannotRetryAsCreate(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "")
	j, in := reserveArchive(t, s, p)
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	next, err := s.NextJob()
	if err != nil || next.ID != j.ID {
		t.Fatal(next, err)
	}
	if got, err := s.frozenSiteApply(j.ID); err != nil || !reflect.DeepEqual(got, in) {
		t.Fatal("recovery changed attempt", got, err)
	}
	assertArchiveReservation(t, s, j, in, "restoring")
	if err := s.Finish(j, "needs_attention", "future Root implementation pending", nil); err != nil {
		t.Fatal(err)
	}
	before := reservationFingerprint(t, s)
	if err := s.Retry(j.ID, "admin"); err == nil {
		t.Fatal("restore dispatched through ordinary retry")
	}
	if _, err := s.QueueSiteAction(j.SiteID, "enable_site", "admin"); err == nil {
		t.Fatal("attention restore exposed as editable website")
	}
	if before != reservationFingerprint(t, s) {
		t.Fatal("blocked retry changed original request")
	}
}

func TestArchiveRestoreReservationWorkerOlderRootRejectionNeverFallsThroughToApply(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "")
	id, err := s.queueSiteArchiveRestore(p.Site.ID, p.Evidence.SnapshotSHA, p.Site.Domain, ID(), "admin", p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	mutations := 0
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" && (strings.HasPrefix(r.URL.Path, "/v1/sites/") || strings.HasPrefix(r.URL.Path, "/v1/site-apply-operations")) {
			mu.Lock()
			mutations++
			mu.Unlock()
		}
		if r.Method == "POST" && r.URL.Path == "/v1/site-apply-operations" {
			var in ApplyRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !validArchiveRestoreRequest(in) {
				t.Error("invalid restore dispatch", err)
			}
			v := SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "rejected", Error: "older Root restore unavailable"}
			b, _ := json.Marshal(v)
			return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
		}
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(`{"error":"no Root restore implementation"}`))}, nil
	})}}
	done := make(chan struct{})
	go func() { RunWorker(ctx, s, ex); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j, err := s.Job(id)
		if err != nil {
			t.Fatal(err)
		}
		if j.State == "needs_attention" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not retain prepared restore", j)
		}
		time.Sleep(30 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if mutations != 1 {
		t.Fatal("restore fell through to website mutation", mutations)
	}
	j, err := s.Job(id)
	if err != nil {
		t.Fatal(err)
	}
	in, err := s.frozenSiteApply(id)
	if err != nil {
		t.Fatal(err)
	}
	assertArchiveReservation(t, s, j, in, "needs_attention")
}

func TestArchiveRestoreOptionalWireFieldPreservesHistoricalRequestHash(t *testing.T) {
	in := ApplyRequest{Operation: "archive", AttemptID: ID(), Site: Site{ID: ID(), Name: "legacy", Domain: "legacy.localhost", Slug: "legacy-site"}, Enabled: true, JobID: ID()}
	legacy := struct {
		Operation         string `json:"operation,omitempty"`
		AttemptID         string `json:"attempt_id,omitempty"`
		ExpectedConfigSHA string `json:"expected_config_sha,omitempty"`
		Site              Site   `json:"site"`
		Sites             []Site `json:"sites,omitempty"`
		Enabled           bool   `json:"enabled"`
		JobID             string `json:"job_id"`
	}{in.Operation, in.AttemptID, in.ExpectedConfigSHA, in.Site, in.Sites, in.Enabled, in.JobID}
	a, _ := json.Marshal(in)
	b, _ := json.Marshal(legacy)
	if string(a) != string(b) || SiteApplyRequestSHA(in) != Hash(string(b)) {
		t.Fatal("M165 changed prior frozen archive request digest")
	}
	in.ArchiveRestore = &ArchiveRestoreIntent{}
	if siteApplyKindMatches(in, "archive_site") || siteOperationSuccess(in, "archived") {
		t.Fatal("restore intent attached to archive admitted")
	}
}

func TestArchiveRestoreReservationSerializesSeparateConnectionsAndHistoricalDomains(t *testing.T) {
	for _, name := range []string{"same_request", "same_historical_domain"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "concurrent.db")
			first, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer first.DB.Close()
			a := archiveReservationFixture(t, first, "")
			b := a
			keyA, keyB := ID(), ID()
			if name == "same_request" {
				keyB = keyA
			} else {
				b.Site.ID = ID()
				b.Site.Name = "another old archive"
				b.Site.Slug = "other-archive"
				b.Evidence.SiteID = b.Site.ID
				b.Evidence.Slug = b.Site.Slug
				b.Evidence.JobID = ID()
				b.Evidence.AttemptID = ID()
				b.Evidence.SnapshotSHA = Hash("second source")
				raw, _ := json.Marshal(b.Site.Settings)
				if _, err = first.DB.Exec(`INSERT INTO sites(id,name,slug,domain,status,created_at,updated_at,runtime_instance_id,php_version_id,settings_json,settings_revision) VALUES(?,?,?,?,'archived',?,?,'static','',?,?)`, b.Site.ID, b.Site.Name, "archived-"+b.Site.ID[:23], "archived-"+b.Site.ID+".invalid", b.Site.CreatedAt, b.Site.UpdatedAt, string(raw), b.Site.SettingsRevision); err != nil {
					t.Fatal(err)
				}
				if _, err = first.DB.Exec(`INSERT INTO site_archives(site_id,original_slug,original_domain,php_version_id,runtime_instance_id,archived_at) VALUES(?,?,?,'','static',?)`, b.Site.ID, b.Site.Slug, b.Site.Domain, Now()); err != nil {
					t.Fatal(err)
				}
			}
			second, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer second.DB.Close()
			type result struct {
				id  string
				err error
			}
			results := make(chan result, 2)
			start := make(chan struct{})
			for _, input := range []struct {
				s   *Store
				p   SiteArchiveRestorePlan
				key string
			}{{first, a, keyA}, {second, b, keyB}} {
				go func(input struct {
					s   *Store
					p   SiteArchiveRestorePlan
					key string
				}) {
					<-start
					id, err := input.s.queueSiteArchiveRestore(input.p.Site.ID, input.p.Evidence.SnapshotSHA, input.p.Site.Domain, input.key, "admin", input.p)
					results <- result{id, err}
				}(input)
			}
			close(start)
			one, two := <-results, <-results
			if one.err != nil && two.err != nil {
				t.Fatal("both reservations lost", one.err, two.err)
			}
			var count int
			if err = first.DB.QueryRow(`SELECT count(*) FROM jobs WHERE kind='restore_archive'`).Scan(&count); err != nil || count != 1 {
				t.Fatal("duplicate restore jobs", count, err)
			}
			if name == "same_request" {
				id, err := second.queueSiteArchiveRestore(a.Site.ID, a.Evidence.SnapshotSHA, a.Site.Domain, keyA, "admin", SiteArchiveRestorePlan{})
				if err != nil {
					t.Fatal(err)
				}
				if one.err == nil && one.id != id || two.err == nil && two.id != id {
					t.Fatal("two identities committed", one, two, id)
				}
			} else {
				var owner string
				if err = first.DB.QueryRow(`SELECT site_id FROM site_domains WHERE domain=?`, a.Site.Domain).Scan(&owner); err != nil {
					t.Fatal(err)
				}
				if owner != a.Site.ID && owner != b.Site.ID {
					t.Fatal("unknown domain owner", owner)
				}
				loser := a
				if owner == a.Site.ID {
					loser = b
				}
				before := reservationFingerprint(t, first)
				if _, err = first.queueSiteArchiveRestore(loser.Site.ID, loser.Evidence.SnapshotSHA, loser.Site.Domain, ID(), "admin", loser); err == nil {
					t.Fatal("second historical archive took existing domain")
				}
				if before != reservationFingerprint(t, first) {
					t.Fatal("losing archive changed winner or history")
				}
				if err = first.DB.QueryRow(`SELECT count(*) FROM site_archives`).Scan(&count); err != nil || count != 2 {
					t.Fatal("historical archive removed", count, err)
				}
			}
		})
	}
}

func TestArchiveRestoreFrozenIntentRejectsUnknownOrAlteredIdentity(t *testing.T) {
	for _, name := range []string{"source_attempt", "source_job", "same_source_attempt", "same_source_job", "digest", "operation", "sites", "config_hash", "runtime", "php_version", "TLS_digest", "domain", "settings", "pool"} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			p := archiveReservationFixture(t, s, "")
			j, in := reserveArchive(t, s, p)
			switch name {
			case "source_attempt":
				in.ArchiveRestore.SourceAttempt = "bad"
			case "source_job":
				in.ArchiveRestore.SourceJobID = "bad"
			case "same_source_attempt":
				in.ArchiveRestore.SourceAttempt = in.AttemptID
			case "same_source_job":
				in.ArchiveRestore.SourceJobID = in.JobID
			case "digest":
				in.ArchiveRestore.SnapshotSHA = "bad"
			case "operation":
				in.Operation = "archive"
			case "sites":
				in.Sites = []Site{in.Site}
			case "config_hash":
				in.ExpectedConfigSHA = Hash("config")
			case "runtime":
				in.Site.RuntimeInstanceID = "foreign"
			case "php_version":
				in.Site.PHPVersionID = "php-invented"
				in.Site.RuntimeInstanceID = PHPInstanceID(in.Site)
			case "TLS_digest":
				in.ArchiveRestore.CertificateSHA = Hash("foreign")
			case "domain":
				in.Site.Domain = "not a domain"
			case "settings":
				in.Site.Settings.WebServer = "apache"
			case "pool":
				in.ArchiveRestore.PoolEnabled = true
			}
			if validArchiveRestoreRequest(in) || siteApplyKindMatches(in, j.Kind) {
				t.Fatal("invalid frozen intent admitted", name)
			}
			var values map[string]json.RawMessage
			if err := json.Unmarshal([]byte(j.Payload), &values); err != nil {
				t.Fatal(err)
			}
			values[siteApplyPayloadKey], _ = json.Marshal(in)
			raw, _ := json.Marshal(values)
			if _, err := s.DB.Exec(`UPDATE jobs SET payload=? WHERE id=?`, string(raw), j.ID); err != nil {
				t.Fatal(err)
			}
			before := reservationFingerprint(t, s)
			if _, err := s.freezeSiteApply(j, in); err == nil {
				t.Fatal("damaged frozen intent reaccepted")
			}
			if before != reservationFingerprint(t, s) {
				t.Fatal("invalid intent changed reserved data")
			}
		})
	}
}
