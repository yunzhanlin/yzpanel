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

func TestPhpMyAdminPortalCreatesOnlyTheExactProtectedSite(t *testing.T) {
	s, a, login := wafTaskTestServer(t)
	accessUser(t, s, "pma-portal-full", "admin", nil)
	accessUser(t, s, "pma-portal-delegated", "admin", []string{"system-tools"})

	const domain = "pma.example.test"
	project, key := ID(), ID()
	now := time.Now()
	leaf, private, ca := certificateFixture(t, []string{domain}, now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth)
	cert, err := s.SaveCertificate("portal test", leaf+ca, private, ID(), "pma-portal-full")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case "/v1/docker/projects/" + project + "/phpmyadmin-access":
			send(w, http.StatusOK, PhpMyAdminAccessReport{
				ProjectID: project, TemplateID: PhpMyAdmin523Template, Image: phpMyAdminTemplateImage(PhpMyAdmin523Template),
				ObservedAt: now.Format(time.RFC3339Nano), Listener: ComposeHTTPListenerStatus{Port: 18962, HTTPStatus: 200},
			})
		case "/v1/software/nginx-waf/web-admission":
			send(w, http.StatusOK, map[string]any{"ready": true, "implementation_version": WAFVersion})
		default:
			t.Fatalf("unexpected executor route %q", r.URL.Path)
		}
		return w.Result(), nil
	})}}

	full, scoped := login("pma-portal-full"), login("pma-portal-delegated")
	submit := func(cookie *http.Cookie, domain, requestKey string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"domain": domain, "certificate_id": cert.ID, "expected_port": 18962})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/api/docker/projects/"+project+"/phpmyadmin-https", strings.NewReader(string(body)))
		r.Host = "panel.example.test"
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", wafBackupArchiveCoreCSRF(t, a, cookie))
		r.Header.Set("Idempotency-Key", requestKey)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if response := submit(scoped, domain, key); response.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("delegated account reached the portal: HTTP %d, calls %d", response.Code, calls)
	}
	if response := submit(full, "outside.example.test", key); response.Code != http.StatusConflict || calls != 0 {
		t.Fatalf("certificate mismatch not rejected before dispatch: HTTP %d, calls %d", response.Code, calls)
	}
	created := submit(full, domain, key)
	if created.Code != http.StatusAccepted || calls != 2 {
		t.Fatalf("portal was not queued exactly once: HTTP %d, calls %d, answer %s", created.Code, calls, created.Body.String())
	}
	sites, err := s.Sites()
	if err != nil || len(sites) != 1 {
		t.Fatal("expected one reserved site", err)
	}
	site := sites[0]
	if site.Domain != domain || site.PHPVersionID != "" || site.Settings.PhpMyAdminPanelProject != project ||
		site.Settings.ProxyURL != "http://127.0.0.1:18962" || site.Settings.TLS == nil ||
		!site.Settings.TLS.Redirect || site.Settings.TLS.CertificateID != cert.ID || !site.Settings.PublicIngress {
		t.Fatal("initial site does not require the exact protected HTTPS proxy", site)
	}
	name, err := s.ProjectSiteReference(project)
	if err != nil || name != site.Name {
		t.Fatal("missing exclusive binding for app removal", err)
	}
	if duplicate := submit(full, domain, key); duplicate.Code != http.StatusAccepted ||
		duplicate.Body.String() != created.Body.String() || calls != 2 {
		t.Fatal("did not recover the original creation receipt without dispatch", duplicate.Code, calls)
	}
}
