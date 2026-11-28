package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/bcrypt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func inventoryArchiveFixture(t *testing.T, s *Store, slug string) ArchivedSite {
	t.Helper()
	if _, e := s.CreateSite("归档 "+slug, slug, ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	create, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(create, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.QueueSiteArchive(create.SiteID, slug+".localhost", ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	archive, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(archive, "archived", "", nil); e != nil {
		t.Fatal(e)
	}
	return ArchivedSite{ID: create.SiteID, Name: "归档 " + slug, Domain: slug + ".localhost", Slug: slug}
}

func TestSiteArchiveInventoryFiltersOriginalIdentityAndBoundsPages(t *testing.T) {
	s := testStore(t)
	for i := 0; i < 11; i++ {
		inventoryArchiveFixture(t, s, fmt.Sprintf("saved-%02d", i))
	}
	if _, e := s.CreateSite("active", "active-site", ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	first, e := s.SiteArchiveInventory(1, 10, "")
	if e != nil || first.Total != 11 || len(first.Items) != 10 {
		t.Fatal(first, e)
	}
	last, e := s.SiteArchiveInventory(2, 10, "")
	if e != nil || last.Total != 11 || len(last.Items) != 1 {
		t.Fatal(last, e)
	}
	seen := map[string]bool{}
	for _, item := range append(first.Items, last.Items...) {
		if seen[item.ID] || !strings.HasPrefix(item.Domain, "saved-") || item.RestoreSupported {
			t.Fatal("duplicate or fabricated archive identity/capability", item)
		}
		seen[item.ID] = true
	}
	for _, query := range []string{"saved-03", "SAVED-03.LOCALHOST", "归档 saved-03"} {
		out, e := s.SiteArchiveInventory(1, 20, query)
		if e != nil || out.Total != 1 || len(out.Items) != 1 || out.Items[0].Slug != "saved-03" {
			t.Fatal(out, e)
		}
	}
	for _, query := range []string{"%", "_", "' OR 1=1 --"} {
		out, e := s.SiteArchiveInventory(1, 20, query)
		if e != nil || out.Total != 0 || len(out.Items) != 0 {
			t.Fatal("search was treated as SQL or wildcard", out, e)
		}
	}
	for _, bounds := range [][2]int{{0, 20}, {-1, 20}, {1000001, 20}, {1, 100}, {1, 0}} {
		if _, e := s.SiteArchiveInventory(bounds[0], bounds[1], ""); e == nil {
			t.Fatal("unbounded archive query admitted", bounds)
		}
	}
}

func TestSiteArchiveInventoryRejectsForeignEvidenceAndKeepsMissingArchives(t *testing.T) {
	id := ID()
	base := ArchivedSite{ID: id, Domain: "old.localhost", Slug: "old-site", PHPVersionID: "php-8.4.25"}
	valid := ArchiveEvidence{SiteID: id, Domain: base.Domain, Slug: base.Slug, PHPVersionID: base.PHPVersionID, Source: "manifest", SnapshotSHA: Hash("archive"), JobID: ID(), AttemptID: ID(), Checked: true}
	for _, scenario := range []string{"verified", "legacy", "missing", "domain", "slug", "php", "changed", "duplicate", "foreign", "digest", "source"} {
		t.Run(scenario, func(t *testing.T) {
			out := SiteArchiveInventory{Items: []ArchivedSite{base}}
			v := valid
			list := []ArchiveEvidence{v}
			want := "verified"
			switch scenario {
			case "legacy":
				v.Source = "legacy_transaction"
			case "missing":
				list = nil
				want = "missing"
			case "domain":
				v.Domain = "foreign.localhost"
				want = "mismatch"
			case "slug":
				v.Slug = "foreign"
				want = "mismatch"
			case "php":
				v.PHPVersionID = "php-8.5.10"
				want = "mismatch"
			case "changed":
				v.Checked = false
				v.Detail = "PHP 池尚未停止"
				want = "changed"
			case "duplicate":
				list = append(list, v)
			case "foreign":
				v.SiteID = ID()
			case "digest":
				v.SnapshotSHA = strings.Repeat("z", 64)
			case "source":
				v.Source = "unknown"
			}
			if len(list) == 1 {
				list[0] = v
			}
			e := joinArchiveEvidence(&out, list)
			invalid := scenario == "duplicate" || scenario == "foreign" || scenario == "digest" || scenario == "source"
			if invalid {
				if e == nil {
					t.Fatal("untrusted Root evidence admitted")
				}
				return
			}
			if e != nil || len(out.Items) != 1 || out.Items[0].Integrity != want || out.Items[0].RestoreSupported {
				t.Fatal(out, e)
			}
			if want == "mismatch" && out.Items[0].Evidence != nil {
				t.Fatal("foreign metadata exposed as the original archive")
			}
		})
	}
}

func TestSiteArchiveInventoryHTTPPreservesRowsOnRootFailureAndRestrictsAccounts(t *testing.T) {
	s := testStore(t)
	item := inventoryArchiveFixture(t, s, "inventory-archive")
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer", "operator"} {
		if _, e := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); e != nil {
			t.Fatal(e)
		}
		if role != "admin" {
			if _, e := s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,?,?)`, role, role, `["`+item.ID+`"]`); e != nil {
				t.Fatal(e)
			}
		}
	}
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if e != nil {
		t.Fatal(e)
	}
	calls, mode := 0, "missing"
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/sites/archives" || r.URL.Query().Get("ids") != item.ID {
			t.Fatal("inventory performed a mutation or disclosed unrelated identities", r.Method, r.URL.Path)
		}
		if mode == "offline" {
			return nil, errors.New("test executor unavailable")
		}
		body := "[]"
		if mode == "invalid" {
			body = `[{}]`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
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
	base := "/api/sites/archives"
	if w := request(base, nil); w.Code != 401 || calls != 0 {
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
			continue
		}
		if w := request(base, cookie); w.Code != 403 || calls != 0 {
			t.Fatal("scoped account saw global archives", role, w.Code, calls)
		}
	}
	for _, query := range []string{"?page=0", "?page=-1", "?page=x", "?page=1000001", "?page_size=100", "?page_size=", "?page=1&page=2", "?unknown=1"} {
		if w := request(base+query, admin); w.Code != 400 || calls != 0 {
			t.Fatal("invalid query reached Root", query, w.Code, calls)
		}
	}
	var beforeJobs, beforeAudit int
	_ = s.DB.QueryRow(`SELECT count(*) FROM jobs`).Scan(&beforeJobs)
	_ = s.DB.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&beforeAudit)
	for _, scenario := range []string{"missing", "offline", "invalid"} {
		mode = scenario
		w := request(base, admin)
		var out SiteArchiveInventory
		if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil || w.Code != 200 || out.Total != 1 || len(out.Items) != 1 || out.Items[0].Domain != item.Domain || out.Items[0].RestoreSupported {
			t.Fatal(w.Code, w.Body.String(), e)
		}
		if scenario == "missing" {
			if out.Items[0].Integrity != "missing" || out.CheckedAt == "" || out.Error != "" {
				t.Fatal(out)
			}
		} else if out.Items[0].Integrity != "unavailable" || out.CheckedAt != "" || out.Error == "" {
			t.Fatal(out)
		}
	}
	before := calls
	if w := request(base+"?q=not-found", admin); w.Code != 200 || calls != before || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatal(w.Code, w.Body.String(), calls)
	}
	var afterJobs, afterAudit int
	_ = s.DB.QueryRow(`SELECT count(*) FROM jobs`).Scan(&afterJobs)
	_ = s.DB.QueryRow(`SELECT count(*) FROM audit_logs`).Scan(&afterAudit)
	if afterJobs != beforeJobs || afterAudit != beforeAudit {
		t.Fatal("read-only inventory created tasks or audit mutations")
	}
}
