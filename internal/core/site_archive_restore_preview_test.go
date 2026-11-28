package core

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func archivePreviewFixture(t *testing.T, s *Store, php string) SiteArchiveRestorePlan {
	t.Helper()
	if php != "" {
		r, _ := runtimecatalog.Find(php)
		if e := s.RecordInstallation(r, "amd64"); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.CreateSite("归档预览", "preview-site", ID(), "admin", php); e != nil {
		t.Fatal(e)
	}
	j, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(j, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	site, e := s.Site(j.SiteID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.QueueSiteArchive(site.ID, site.Domain, ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	archive, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(archive, "archived", "", nil); e != nil {
		t.Fatal(e)
	}
	out := SiteArchiveRestorePlan{Site: site, PoolActive: php != "", PoolEnabled: php != "", Evidence: ArchiveEvidence{SiteID: site.ID, Domain: site.Domain, Slug: site.Slug, PHPVersionID: php, Source: "manifest", SnapshotSHA: Hash("fixture"), JobID: archive.ID, AttemptID: ID(), OriginalEnabled: true, Checked: true}, Checks: []ArchiveRestoreCheck{}}
	for _, key := range []string{"archive_files", "archive_pool", "managed_domains", "runtime_files", "certificate_files", "shared_operations"} {
		out.Checks = append(out.Checks, ArchiveRestoreCheck{Key: key, State: "pass", Detail: "已核对"})
	}
	return out
}

func archivePreviewCheck(out SiteArchiveRestorePreview, key string) ArchiveRestoreCheck {
	for _, c := range out.Checks {
		if c.Key == key {
			return c
		}
	}
	return ArchiveRestoreCheck{}
}

func archivePreviewCoreFingerprint(t *testing.T, s *Store) string {
	t.Helper()
	var b strings.Builder
	for _, table := range []string{"sites", "site_archives", "site_domains", "jobs", "audit_logs", "runtime_installations", "runtime_jobs", "runtime_instances"} {
		rows, e := s.DB.Query(`SELECT * FROM ` + table + ` ORDER BY rowid`)
		if e != nil {
			t.Fatal(e)
		}
		columns, e := rows.Columns()
		if e != nil {
			t.Fatal(e)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			args := make([]any, len(columns))
			for i := range values {
				args[i] = &values[i]
			}
			if e = rows.Scan(args...); e != nil {
				t.Fatal(e)
			}
			raw, e := json.Marshal(values)
			if e != nil {
				t.Fatal(e)
			}
			b.Write(raw)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
	}
	return Hash(b.String())
}

func TestArchiveRestorePreviewValidatesOriginalIdentityAndNeverOffersExecution(t *testing.T) {
	for _, scenario := range []string{"static", "php", "same_domain_two_archives", "name", "created", "revision", "settings", "runtime_instance", "foreign_site", "bad_digest", "duplicate_checks", "incomplete_checks", "inconsistent_integrity", "unknown_state", "root_down"} {
		t.Run(scenario, func(t *testing.T) {
			s := testStore(t)
			php := ""
			if scenario == "php" {
				php = "php-8.4.25"
			}
			plan := archivePreviewFixture(t, s, php)
			id := plan.Site.ID
			var rootError error
			expected := ""
			switch scenario {
			case "same_domain_two_archives":
				second := archivePreviewFixture(t, s, "")
				if second.Site.ID == id || second.Site.Domain != plan.Site.Domain {
					t.Fatal("fixture did not create independent same-domain archives")
				}
			case "name":
				plan.Site.Name = "changed"
				expected = "identity"
			case "created":
				plan.Site.CreatedAt = "2000-01-01T00:00:00Z"
				expected = "identity"
			case "revision":
				plan.Site.SettingsRevision++
				expected = "identity"
			case "settings":
				plan.Site.Settings.IndexFiles = []string{"other.html"}
				expected = "identity"
			case "runtime_instance":
				plan.Site.RuntimeInstanceID = ID()
				expected = "identity"
			case "foreign_site":
				plan.Site.ID = ID()
				expected = "source"
			case "bad_digest":
				plan.Evidence.SnapshotSHA = strings.Repeat("z", 64)
				expected = "source"
			case "duplicate_checks":
				plan.Checks[1] = plan.Checks[0]
				expected = "source"
			case "incomplete_checks":
				plan.Checks = plan.Checks[:5]
				expected = "source"
			case "inconsistent_integrity":
				plan.Evidence.Checked = false
				expected = "source"
			case "unknown_state":
				plan.Checks[0].State = "guessed"
				expected = "source"
			case "root_down":
				rootError = errors.New("executor offline")
				expected = "source"
			}
			before := archivePreviewCoreFingerprint(t, s)
			out, e := s.SiteArchiveRestorePreview(id, &plan, rootError)
			if e != nil || out.RestoreSupported || out.Site.RestoreSupported || out.Site.ID != id || out.Site.Domain != "preview-site.localhost" {
				t.Fatal(out, e)
			}
			if expected == "" {
				if !out.PrerequisitesMet || out.CheckedAt == "" {
					t.Fatal(out)
				}
			} else if out.PrerequisitesMet || archivePreviewCheck(out, expected).State == "pass" {
				t.Fatal("inconsistent original was admitted", out)
			}
			if expected == "source" && (out.CheckedAt != "" || out.Site.Evidence != nil || out.OriginalPoolActive != nil) {
				t.Fatal("untrusted Root receipt exposed", out)
			}
			if before != archivePreviewCoreFingerprint(t, s) {
				t.Fatal("preview mutated product data")
			}
		})
	}
}

func TestArchiveRestorePreviewValidatesCertificateCoverageExpiryAndRootDigest(t *testing.T) {
	for _, scenario := range []string{"valid", "expired", "uncovered", "missing", "root_digest", "root_certificate_missing"} {
		t.Run(scenario, func(t *testing.T) {
			s := testStore(t)
			plan := archivePreviewFixture(t, s, "")
			now := time.Now()
			hosts := []string{plan.Site.Domain}
			if scenario == "uncovered" {
				hosts = []string{"other.localhost"}
			}
			leaf, key, ca := certificateFixture(t, hosts, now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth)
			cert, e := ParseCertificate(leaf+ca, key, now)
			if e != nil {
				t.Fatal(e)
			}
			cert.ID = ID()
			plan.Site.Settings.TLS = &SiteTLS{CertificateID: cert.ID, Redirect: true}
			plan.CertificateID, plan.CertificateSHA = cert.ID, cert.ChainSHA
			if scenario == "expired" {
				leaf, _, ca = certificateFixture(t, hosts, now.Add(-3*time.Hour), now.Add(-time.Hour), x509.ExtKeyUsageServerAuth)
			}
			if scenario == "root_digest" {
				plan.CertificateSHA = Hash("different root certificate")
			}
			if scenario == "root_certificate_missing" {
				plan.Checks[4].State = "blocked"
				plan.Checks[4].Detail = "服务器证书文件缺失"
				plan.CertificateID, plan.CertificateSHA = "", ""
			}
			settings, _ := json.Marshal(plan.Site.Settings)
			if _, e = s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(settings), plan.Site.ID); e != nil {
				t.Fatal(e)
			}
			metadata, _ := json.Marshal(cert)
			if scenario != "missing" {
				if _, e = s.DB.Exec(`INSERT INTO certificates VALUES(?,?,?,?,?,?,?)`, cert.ID, "test", leaf+ca, []byte("fixture"), string(metadata), ID(), Now()); e != nil {
					t.Fatal(e)
				}
			}
			out, e := s.SiteArchiveRestorePreview(plan.Site.ID, &plan, nil)
			if e != nil || out.PrerequisitesMet != (scenario == "valid") || out.RestoreSupported {
				t.Fatal(out, e)
			}
			if scenario != "valid" && archivePreviewCheck(out, "tls").State != "blocked" && archivePreviewCheck(out, "certificate_files").State != "blocked" {
				t.Fatal(out)
			}
		})
	}
}

func TestArchiveRestorePreviewRejectsDomainReservationsAndRuntimeTransitions(t *testing.T) {
	for _, scenario := range []string{"primary", "slug", "alias_reserved", "php_retired", "php_pending", "site_pending", "settings_invalid"} {
		t.Run(scenario, func(t *testing.T) {
			s := testStore(t)
			php := ""
			if strings.HasPrefix(scenario, "php_") {
				php = "php-8.4.25"
			}
			plan := archivePreviewFixture(t, s, php)
			key := "domains"
			switch scenario {
			case "primary", "slug", "alias_reserved":
				slug, domain := "other-site", "other-site.localhost"
				if scenario == "primary" {
					domain = plan.Site.Domain
				}
				if scenario == "slug" {
					slug = plan.Site.Slug
					key = "slug"
				}
				if _, e := s.CreateSiteAtDomain("occupied", slug, domain, ID(), "admin"); e != nil {
					t.Fatal(e)
				}
				if scenario == "alias_reserved" {
					plan.Site.Settings.Domains = []string{"reserved.localhost"}
					b, _ := json.Marshal(plan.Site.Settings)
					if _, e := s.DB.Exec(`UPDATE sites SET settings_json=? WHERE id=?`, string(b), plan.Site.ID); e != nil {
						t.Fatal(e)
					}
					var other string
					_ = s.DB.QueryRow(`SELECT id FROM sites WHERE domain=?`, domain).Scan(&other)
					if _, e := s.DB.Exec(`INSERT INTO site_domains VALUES(?,?,?)`, "reserved.localhost", other, ID()); e != nil {
						t.Fatal(e)
					}
				}
			case "php_retired":
				_, _ = s.DB.Exec(`UPDATE runtime_installations SET status='quarantined' WHERE id=?`, php)
				key = "php"
			case "php_pending":
				_, e := s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,'restore_runtime','needs_attention',?,?,?)`, ID(), php, ID(), Now(), Now())
				if e != nil {
					t.Fatal(e)
				}
				key = "php"
			case "site_pending":
				_, e := s.DB.Exec(`INSERT INTO jobs(id,site_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,'archive_site','needs_attention',?,?,?)`, ID(), plan.Site.ID, ID(), Now(), Now())
				if e != nil {
					t.Fatal(e)
				}
				key = "jobs"
			case "settings_invalid":
				_, _ = s.DB.Exec(`UPDATE sites SET settings_json='{"domains":["invalid"]}' WHERE id=?`, plan.Site.ID)
				key = "settings"
			}
			out, e := s.SiteArchiveRestorePreview(plan.Site.ID, &plan, nil)
			if e != nil || out.PrerequisitesMet || archivePreviewCheck(out, key).State != "blocked" {
				t.Fatal(out, e)
			}
		})
	}
}

func TestArchiveRestorePreviewHTTPRequiresAdministratorAndKeepsCoreRecordOnRootFailure(t *testing.T) {
	s := testStore(t)
	plan := archivePreviewFixture(t, s, "")
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer", "operator"} {
		if _, e := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); e != nil {
			t.Fatal(e)
		}
		if role != "admin" {
			if _, e := s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,?,?)`, role, role, `["`+plan.Site.ID+`"]`); e != nil {
				t.Fatal(e)
			}
		}
	}
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	offline := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/sites/"+plan.Site.ID+"/archive-restore-plan" || r.URL.RawQuery != "" {
			t.Fatal("preview mutated or selected a domain", r.Method, r.URL.Path)
		}
		if offline {
			return nil, errors.New("executor unavailable")
		}
		body, _ := json.Marshal(plan)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}}
	request := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/sites/archives/" + plan.Site.ID + "/restore-preview"
	if w := request(path, nil); w.Code != 401 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	var admin *http.Cookie
	for _, role := range []string{"viewer", "operator", "admin"} {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+role+`","password":"test-password-long"}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		cookie := w.Result().Cookies()[0]
		if role == "admin" {
			admin = cookie
		} else if w := request(path, cookie); w.Code != 403 || calls != 0 {
			t.Fatal(w.Code, calls)
		}
	}
	for _, invalid := range []string{path + "?force=true", path + "?q=x", strings.Replace(path, plan.Site.ID, "bad", 1)} {
		if w := request(invalid, admin); w.Code != 400 || calls != 0 {
			t.Fatal(w.Code, calls)
		}
	}
	if w := request(strings.Replace(path, plan.Site.ID, ID(), 1), admin); w.Code != 404 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	for _, down := range []bool{false, true} {
		offline = down
		w := request(path, admin)
		var out SiteArchiveRestorePreview
		if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil || w.Code != 200 || out.Site.ID != plan.Site.ID || out.RestoreSupported || out.PrerequisitesMet == down {
			t.Fatal(w.Code, w.Body.String(), e)
		}
		if strings.Contains(w.Body.String(), `"settings":`) || strings.Contains(w.Body.String(), `"config":`) || strings.Contains(w.Body.String(), `"binding":`) {
			t.Fatal("private plan leaked")
		}
	}
}
