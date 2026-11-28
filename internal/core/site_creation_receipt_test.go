package core

import (
	"encoding/json"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSiteCreationReceiptSurvivesArchive(t *testing.T) {
	for _, release := range []string{"", "php-8.5.10"} {
		t.Run("release="+release, func(t *testing.T) {
			s := testStore(t)
			if release != "" {
				r, _ := runtimecatalog.Find(release)
				if e := s.RecordInstallation(r, "amd64"); e != nil {
					t.Fatal(e)
				}
			}
			key := ID()
			original, e := s.CreateSiteAtDomain("原网站", "receipt-site", "receipt.example.test", key, "admin", release)
			if e != nil {
				t.Fatal(e)
			}
			create, e := s.NextJob()
			if e != nil || create.ID != original {
				t.Fatal(e)
			}
			if e = s.Finish(create, "running", "", nil); e != nil {
				t.Fatal(e)
			}
			archiveID, e := s.QueueSiteArchive(create.SiteID, "receipt.example.test", ID(), "admin")
			if e != nil {
				t.Fatal(e)
			}
			archive, e := s.NextJob()
			if e != nil || archive.ID != archiveID {
				t.Fatal(e)
			}
			if e = s.Finish(archive, "archived", "", nil); e != nil {
				t.Fatal(e)
			}
			before, _ := s.Job(original)
			same, e := s.CreateSiteAtDomain("原网站", "receipt-site", "receipt.example.test", key, "admin", release)
			if e != nil || same != original {
				t.Fatalf("original creation receipt lost after normal Store archive: got=%q err=%v", same, e)
			}
			after, _ := s.Job(original)
			if before.Payload != after.Payload || before.State != after.State || before.UpdatedAt != after.UpdatedAt {
				t.Fatal("observation changed original job")
			}
			var jobs, sites int
			_ = s.DB.QueryRow(`SELECT count(*) FROM jobs`).Scan(&jobs)
			_ = s.DB.QueryRow(`SELECT count(*) FROM sites`).Scan(&sites)
			if jobs != 2 || sites != 1 {
				t.Fatal("receipt read re-created resources", jobs, sites)
			}
		})
	}
}
func TestSiteCreationReceiptRejectsAnotherJobKind(t *testing.T) {
	s := testStore(t)
	_, e := s.CreateSite("原网站", "kind-site", ID(), "admin")
	if e != nil {
		t.Fatal(e)
	}
	create, _ := s.NextJob()
	if e = s.Finish(create, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	key := ID()
	archive, e := s.QueueSiteArchive(create.SiteID, "kind-site.localhost", key, "admin")
	if e != nil {
		t.Fatal(e)
	}
	same, e := s.CreateSite("原网站", "kind-site", key, "admin")
	if e == nil {
		t.Fatalf("archive job %s accepted as creation receipt %s", archive, same)
	}
}
func TestSiteCreationReceiptBindsNewCreator(t *testing.T) {
	s := testStore(t)
	key := ID()
	_, e := s.CreateSite("原网站", "owner-site", key, "admin")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateSite("原网站", "owner-site", key, "other-admin"); e == nil {
		t.Fatal("new receipt accepted under another creator")
	}
}
func TestSiteCreationReceiptHTTPObservesBeforeNewWAFAdmission(t *testing.T) {
	s := testStore(t)
	a := &Server{Store: s, Executor: readyWAFAdmissionClient(t)}
	body := `{"name":"回执网站","slug":"http-receipt","domain":"http-receipt.example.test"}`
	key := ID()
	call := func(k string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/sites", strings.NewReader(body))
		r.Header.Set("Idempotency-Key", k)
		w := httptest.NewRecorder()
		a.createSite(w, r, identity{Username: "admin"})
		return w
	}
	first := call(key)
	if first.Code != 202 {
		t.Fatal(first.Code, first.Body.String())
	}
	var reply map[string]string
	_ = json.Unmarshal(first.Body.Bytes(), &reply)
	a.Executor = nil // Only a constructed peer outage; not an actual Root stop.
	same := call(key)
	if same.Code != 202 || same.Body.String() != first.Body.String() {
		t.Fatal("registered original receipt was treated as a new WAF write", same.Code, same.Body.String())
	}
	fresh := call(ID())
	if fresh.Code != 409 {
		t.Fatal("new creation bypassed WAF admission", fresh.Code)
	}
	var count int
	_ = s.DB.QueryRow(`SELECT count(*) FROM jobs`).Scan(&count)
	if count != 1 {
		t.Fatal("read or rejected write changed job count", count)
	}
}

// A semantic snapshot of the business tables touched by website creation.
// This is not a byte-for-byte SQLite/WAL or whole-host integrity claim.
func siteCreationTables(t *testing.T, s *Store) string {
	t.Helper()
	var all []any
	for _, name := range []string{"sites", "site_domains", "jobs", "site_archives", "audit_logs", "app_site_bindings", "runtime_installations", "runtime_jobs", "php_extensions"} {
		rows, e := s.DB.Query(`SELECT * FROM ` + name + ` ORDER BY rowid`)
		if e != nil {
			t.Fatal(e)
		}
		cols, e := rows.Columns()
		if e != nil {
			t.Fatal(e)
		}
		var records [][]any
		for rows.Next() {
			values := make([]any, len(cols))
			refs := make([]any, len(cols))
			for i := range values {
				refs[i] = &values[i]
			}
			if e = rows.Scan(refs...); e != nil {
				t.Fatal(e)
			}
			records = append(records, values)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
		all = append(all, []any{name, cols, records})
	}
	b, e := json.Marshal(all)
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func TestSiteCreationReceiptPreservesLegacyBytesAndRejectsDamagedIdentity(t *testing.T) {
	for _, mode := range []string{"legacy", "null", "unknown-format", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			key := ID()
			job, e := s.CreateSite("旧网站", "legacy-receipt", key, "admin")
			if e != nil {
				t.Fatal(e)
			}
			var raw string
			if e = s.DB.QueryRow(`SELECT payload FROM jobs WHERE id=?`, job).Scan(&raw); e != nil {
				t.Fatal(e)
			}
			var fields map[string]json.RawMessage
			if e = json.Unmarshal([]byte(raw), &fields); e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "legacy":
				delete(fields, "creation")
			case "null":
				fields["creation"] = json.RawMessage(`null`)
			case "unknown-format":
				var ident map[string]any
				_ = json.Unmarshal(fields["creation"], &ident)
				ident["format"] = 2
				fields["creation"], _ = json.Marshal(ident)
			}
			data, _ := json.Marshal(fields)
			if mode == "malformed" {
				data = []byte("{")
			}
			if _, e = s.DB.Exec(`UPDATE jobs SET payload=? WHERE id=?`, string(data), job); e != nil {
				t.Fatal(e)
			}
			before := siteCreationTables(t, s)
			got, e := s.CreateSite("旧网站", "legacy-receipt", key, "admin")
			if mode == "legacy" {
				if e != nil || got != job {
					t.Fatal("legacy original receipt lost", got, e)
				}
			} else if e == nil {
				t.Fatal("damaged identity treated as legacy", got)
			}
			if siteCreationTables(t, s) != before {
				t.Fatal("observing original payload rewrote history or resources")
			}
		})
	}
}
func TestSiteCreationReceiptBeforeRuntimeRetirementGate(t *testing.T) {
	s := testStore(t)
	release, _ := runtimecatalog.Find("php-8.5.10")
	if e := s.RecordInstallation(release, "amd64"); e != nil {
		t.Fatal(e)
	}
	key := ID()
	job, e := s.CreateSite("版本回执", "retired-receipt", key, "admin", release.ID)
	if e != nil {
		t.Fatal(e)
	}
	create, _ := s.NextJob()
	// A failed creation never bound the PHP runtime. Retiring that now-unused
	// version is permitted; archived successful PHP sites remain protected.
	if e = s.Finish(create, "stopped", "constructed site apply failure", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.QueueRuntimeLifecycle(release.ID, "retire", ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	if s.RuntimeInstalled(release.ID) {
		t.Fatal("retirement fixture is still available")
	}
	before := siteCreationTables(t, s)
	if original, e := s.CreateSite("版本回执", "retired-receipt", key, "admin", release.ID); e != nil || original != job {
		t.Fatal("original read incorrectly requires an available runtime", original, e)
	}
	if _, e = s.CreateSite("新版本网站", "new-retired-site", ID(), "admin", release.ID); e == nil {
		t.Fatal("new website bypassed retiring runtime gate")
	}
	if siteCreationTables(t, s) != before {
		t.Fatal("receipt read or rejected new request changed business tables")
	}
}
func TestSiteCreationReceiptBeforeExtensionAvailabilityGate(t *testing.T) {
	s := testStore(t)
	release, _ := runtimecatalog.Find("php-8.5.10")
	if e := s.RecordInstallation(release, "amd64"); e != nil {
		t.Fatal(e)
	}
	ext := ExtensionInstallation{ReleaseID: release.ID, ExtensionID: "redis-6.3.0", Version: "6.3.0", Architecture: "amd64", ABI: "no-debug-non-zts-20250925", ModuleSHA: Hash("test module"), InstalledAt: Now()}
	if e := s.RecordPHPExtension(ext); e != nil {
		t.Fatal(e)
	}
	settings := DefaultPHPSettings()
	settings.Extensions = []string{ext.ExtensionID}
	key := ID()
	job, e := s.CreateSiteAtDomainWithPHPSettings("扩展回执", "extension-receipt", "", key, "admin", release.ID, &settings)
	if e != nil {
		t.Fatal(e)
	}
	// Metadata disappearance is a private fixture, not native extension removal.
	if _, e = s.DB.Exec(`DELETE FROM php_extensions WHERE release_id=?`, release.ID); e != nil {
		t.Fatal(e)
	}
	before := siteCreationTables(t, s)
	if got, e := s.CreateSiteAtDomainWithPHPSettings("扩展回执", "extension-receipt", "", key, "admin", release.ID, &settings); e != nil || got != job {
		t.Fatal("original read incorrectly requires extension installation", got, e)
	}
	if _, e = s.CreateSiteAtDomainWithPHPSettings("新扩展网站", "new-extension-site", "", ID(), "admin", release.ID, &settings); e == nil {
		t.Fatal("new website bypassed extension availability")
	}
	if siteCreationTables(t, s) != before {
		t.Fatal("extension gate/receipt changed business tables")
	}
}
func TestSiteCreationReceiptAfterActualLostHTTPReply(t *testing.T) {
	s := testStore(t)
	a := &Server{Store: s, Executor: readyWAFAdmissionClient(t)}
	var calls atomic.Int32
	lost := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			defer close(lost)
			saved := httptest.NewRecorder()
			a.createSite(saved, r, identity{Username: "admin"})
			if saved.Code != 202 {
				t.Error(saved.Code, saved.Body.String())
				w.WriteHeader(500)
				return
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		a.createSite(w, r, identity{Username: "admin"})
	}))
	defer peer.Close()
	body := `{"name":"丢回复网站","slug":"wire-receipt","domain":"wire-receipt.example.test"}`
	key := ID()
	call := func(k string) (*http.Response, error) {
		req, e := http.NewRequest("POST", peer.URL+"/api/sites", strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Idempotency-Key", k)
		return peer.Client().Do(req)
	}
	response, e := call(key)
	if e == nil {
		response.Body.Close()
		t.Fatal("first original reply was not lost")
	}
	<-lost
	if calls.Load() != 1 {
		t.Fatal("client automatically replayed original POST", calls.Load())
	}
	var original string
	if e = s.DB.QueryRow(`SELECT id FROM jobs WHERE idempotency_key=?`, key).Scan(&original); e != nil {
		t.Fatal(e)
	}
	a.Executor = nil
	before := siteCreationTables(t, s)
	response, e = call(key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || response.StatusCode != 202 {
		t.Fatal(response.StatusCode, string(raw), e)
	}
	var reply map[string]string
	_ = json.Unmarshal(raw, &reply)
	if reply["job_id"] != original {
		t.Fatal("wire continuation did not return original job")
	}
	if siteCreationTables(t, s) != before || calls.Load() != 2 {
		t.Fatal("explicit original continuation changed resources")
	}
	t.Log("one actual TCP response lost after SQLite commit; explicit same-key read returned original job with nine business tables unchanged; identity/WAF peer constructed")
}
