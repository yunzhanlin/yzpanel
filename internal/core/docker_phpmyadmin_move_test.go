package core

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPhpMyAdminRuntimeMoveReservesAndCommitsExactPortal(t *testing.T) {
	s, a, login := wafTaskTestServer(t)
	accessUser(t, s, "pma-move-full", "admin", nil)
	accessUser(t, s, "pma-move-scoped", "admin", []string{"system-tools"})
	const domain = "pma-move.example.test"
	source, target := ID(), ID()
	now := time.Now()
	leaf, private, ca := certificateFixture(t, []string{domain}, now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth)
	cert, err := s.SaveCertificate("runtime move test", leaf+ca, private, ID(), "pma-move-full")
	if err != nil {
		t.Fatal(err)
	}
	settings := SiteSettings{Mode: "proxy", WebServer: "nginx", ProxyURL: "http://127.0.0.1:18081",
		PublicIngress: true, ProxyPreserveHost: true, TLS: &SiteTLS{CertificateID: cert.ID, Redirect: true},
		PhpMyAdminPanelProject: source}
	jid, err := s.createSiteAtDomain("phpMyAdmin test", "pma-move", domain, ID(), "pma-move-full", "", &settings, source, 18081)
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.NextJob()
	if err != nil || created.ID != jid {
		t.Fatal("create job missing", err)
	}
	if err := s.Finish(created, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	site, err := s.Site(created.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case "/v1/docker/projects/" + source + "/phpmyadmin-https":
			send(w, 200, PhpMyAdminHTTPSReport{ProjectID: source, ConfigSHA: Hash("original config"), ObservedAt: Now(),
				PhpMyAdminHTTPSCandidate: PhpMyAdminHTTPSCandidate{SiteID: site.ID, Domain: domain, Revision: site.SettingsRevision, PanelOnly: true}})
		case "/v1/docker/projects/" + source + "/phpmyadmin-portal-runtimes":
			var in PhpMyAdminPortalRuntimeRequest
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Site.ID != site.ID || in.NextProject != target {
				t.Fatal("executor did not receive the exact source and target")
			}
			send(w, 200, []PhpMyAdminPortalRuntime{{ProjectID: target, Name: "second runtime", TemplateID: PhpMyAdmin523PHP8337Template,
				Port: 18092, PHPVersion: "8.3.37"}})
		default:
			t.Fatalf("unexpected executor route %s", r.URL.Path)
		}
		return w.Result(), nil
	})}}
	owner, delegated := login("pma-move-full"), login("pma-move-scoped")
	submit := func(cookie *http.Cookie, key string) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"expected_revision": site.SettingsRevision, "next_project": target})
		r := httptest.NewRequest(http.MethodPost, "/api/docker/projects/"+source+"/phpmyadmin-https/"+site.ID+"/runtimes", strings.NewReader(string(body)))
		r.Host = "panel.example.test"
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", wafBackupArchiveCoreCSRF(t, a, cookie))
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if blocked := submit(delegated, ID()); blocked.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("delegated action reached executor: %d (%d calls)", blocked.Code, calls)
	}
	key := ID()
	reply := submit(owner, key)
	if reply.Code != http.StatusAccepted {
		t.Fatalf("switch rejected: %d %s", reply.Code, reply.Body.String())
	}
	if replay := submit(owner, key); replay.Body.String() != reply.Body.String() || replay.Code != http.StatusAccepted {
		t.Fatalf("original in-flight switch not recovered: %d %s", replay.Code, replay.Body.String())
	}
	if again := submit(owner, ID()); again.Code != http.StatusConflict {
		t.Fatal("different task duplicated the in-flight reservation")
	}
	for _, project := range []string{source, target} {
		if got, err := s.ProjectSiteReference(project); err != nil || got != site.Name {
			t.Fatalf("missing pending source or target binding: %s %v", got, err)
		}
	}
	if _, err := s.CreateAppProxySite("unrelated", "different", "second.example.test", target, 18092, ID(), "owner"); err == nil {
		t.Fatal("another site bound a reserved project")
	}
	claimed, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(claimed, "running", "restored original after failure", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ProjectSiteReference(target); err != nil || got != "" {
		t.Fatalf("target stayed reserved after verified recovery: %s %v", got, err)
	}
	if retry := submit(owner, ID()); retry.Code != http.StatusAccepted {
		t.Fatalf("new reviewed request rejected: %d %s", retry.Code, retry.Body.String())
	}
	claimed, err = s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(claimed, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	current, err := s.Site(site.ID)
	if err != nil || current.SettingsRevision != site.SettingsRevision+1 || current.Domain != domain ||
		current.Settings.TLS == nil || *current.Settings.TLS != *site.Settings.TLS ||
		current.Settings.PhpMyAdminPanelProject != target || current.Settings.ProxyURL != "http://127.0.0.1:18092" {
		t.Fatalf("portal publication changed its identity or lost the new binding: %+v %v", current, err)
	}
	if got, err := s.ProjectSiteReference(source); err != nil || got != "" {
		t.Fatalf("original project remained attached: %s %v", got, err)
	}
	if got, err := s.ProjectSiteReference(target); err != nil || got != site.Name {
		t.Fatalf("new project was not attached: %s %v", got, err)
	}
}
