package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"strings"
	"testing"
)

func TestSiteHomepageMismatchReportsBoundedMarkerEvidence(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "diagnostic.localhost", Settings: core.DefaultSiteSettings(core.SiteSettings{})}
	// A misrouted response can contain an arbitrary header, including secrets.
	// Diagnostics must distinguish its generation without copying that value.
	marker := strings.Repeat("private-auth-token-", 5000)
	client := &http.Client{Transport: siteTestTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"X-Panel-Config": []string{marker}}, Body: io.NopCloser(strings.NewReader("private-page-body")), Request: r}, nil
	})}
	code, err := verifySiteHomepage(context.Background(), client, site, false)
	if code != 200 || err == nil {
		t.Fatal("old generation was accepted", code, err)
	}
	message := err.Error()
	for _, want := range []string{"HTTP 200", core.Hash(marker), core.Hash(core.Hash(siteHealthBody(site)))} {
		if !strings.Contains(message, want) {
			t.Fatalf("missing generation evidence %q: %s", want, message)
		}
	}
	if len(message) > 400 || strings.Contains(message, "private-auth-token") || strings.Contains(message, "private-page-body") {
		t.Fatal("unbounded or private response evidence in diagnostic")
	}
}

func TestSiteIngressDiagnosticsPreserveStrictMarkersAndLegacyBoundary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       int
		body       string
		stopped    bool
		legacy     bool
		revision   int64
		homeStatus int
		ok         bool
	}{
		{"current", 200, "current", false, false, 1, 0, true},
		{"wrong_status_same_body", 404, "current", false, false, 1, 0, false},
		{"old_generation", 200, "old", false, false, 1, 0, false},
		{"private_response", 403, strings.Repeat("secret-session-body-", 1000), false, false, 1, 0, false},
		{"stopped", 404, "secret-private-not-found", true, false, 1, 0, true},
		{"stopped_still_live", 200, "current", true, false, 1, 0, false},
		{"legacy_missing_marker", 404, "missing", false, true, 0, 200, true},
		{"legacy_short_marker", 200, "short", false, true, 0, 200, true},
		{"legacy_home_failed", 404, "missing", false, true, 0, 503, false},
		{"legacy_flag_does_not_adopt_revised_site", 404, "missing", false, true, 1, 200, false},
		{"modern_does_not_adopt_short_marker", 200, "short", false, false, 0, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := core.Site{ID: core.ID(), Domain: "diagnostic.localhost", SettingsRevision: tc.revision, Settings: core.DefaultSiteSettings(core.SiteSettings{})}
			if tc.stopped {
				site.Status = "stopped"
			}
			body := tc.body
			if body == "current" {
				body = siteHealthBody(site)
			} else if body == "short" {
				body = "panel:" + site.ID
			}
			homeCalls := 0
			client := &http.Client{Transport: siteTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.Host != site.Domain {
					t.Fatal("verification lost explicit host")
				}
				code, content := tc.code, body
				if r.URL.Path == "/" {
					homeCalls++
					code, content = tc.homeStatus, "secret-legacy-page"
				} else if r.URL.Path != siteHealthPath(site) {
					t.Fatal("unexpected probe", r.URL.Path)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(content)), Request: r}, nil
			})}
			err := verifySiteIngressMarkers(context.Background(), client, site, tc.legacy)
			if (err == nil) != tc.ok {
				t.Fatal("acceptance boundary changed", err)
			}
			if tc.legacy && tc.revision == 0 {
				if homeCalls != 1 {
					t.Fatal("legacy fallback missing", homeCalls)
				}
			} else if homeCalls != 0 {
				t.Fatal("unexpected legacy fallback")
			}
			if err == nil {
				return
			}
			var evidence *siteIngressResponseError
			if !errors.As(err, &evidence) || evidence.HTTPStatus != tc.code || evidence.Domain != site.Domain || evidence.SampleBytes > 256 {
				t.Fatal("missing bounded response evidence", err)
			}
			sample := body
			if len(sample) > 256 {
				sample = sample[:256]
			}
			if evidence.SampleSHA256 != core.Hash(sample) || (homeCalls == 1 && evidence.LegacyHomeStatus != tc.homeStatus) {
				t.Fatal("wrong phase or sample evidence", err)
			}
			if strings.Contains(err.Error(), "secret-") || len(err.Error()) > 600 {
				t.Fatal("private or unbounded response was persisted")
			}
		})
	}
}

func TestSiteIngressDiagnosticsCheckEachAliasAndRejectTrailingContent(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "diagnostic.localhost", Settings: core.DefaultSiteSettings(core.SiteSettings{Domains: []string{"alias.localhost"}})}
	for _, tc := range []struct{ aliasBody string }{{"old-alias-generation"}, {siteHealthBody(site) + "trailing"}} {
		calls := []string{}
		client := &http.Client{Transport: siteTestTransport(func(r *http.Request) (*http.Response, error) {
			calls = append(calls, r.Host)
			body := siteHealthBody(site)
			if r.Host == "alias.localhost" {
				body = tc.aliasBody
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})}
		err := verifySiteIngressMarkers(context.Background(), client, site, false)
		var evidence *siteIngressResponseError
		if !errors.As(err, &evidence) || evidence.Domain != "alias.localhost" || strings.Join(calls, ",") != "diagnostic.localhost,alias.localhost" {
			t.Fatal("alias or exact-body check lost", err, calls)
		}
	}
}

func TestSiteIngressRecognizesImplicitDefaultNginxHealthMarker(t *testing.T) {
	const original = "ecefe29b17b58b1ada7035829074d9e8500017473c0afd4f2cbe175ce8ec85ef"
	for _, tc := range []struct {
		name      string
		legacy    bool
		configure func(*core.Site)
		header    bool
		ok        bool
	}{
		{"historical default", true, nil, true, true},
		{"strict current marker", false, nil, true, false},
		{"missing header", true, nil, false, false},
		{"edited settings", true, func(site *core.Site) { site.Settings.DocumentRoot = "public" }, true, false},
		{"same settings at a newer revision", true, func(site *core.Site) { site.SettingsRevision = 1 }, true, true},
		{"Apache binding", true, func(site *core.Site) { site.Settings.WebServer = "apache" }, true, false},
		{"PHP binding", true, func(site *core.Site) { site.PHPVersionID = "php-8.4.27" }, true, false},
		{"foreign site", true, func(site *core.Site) { site.ID = core.ID() }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := core.Site{ID: core.ID(), Domain: "legacy.localhost", Status: "running"}
			marker := "panel:" + site.ID + ":" + original
			if tc.configure != nil {
				tc.configure(&site)
			}
			client := &http.Client{Transport: siteTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.Host != site.Domain || r.URL.Path != siteHealthPath(site) {
					t.Fatal("unexpected site or path", r.Host, r.URL.Path)
				}
				header := http.Header{}
				if tc.header {
					header.Set("X-Panel-Config", core.Hash(marker))
				}
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(marker))}, nil
			})}
			if err := verifySiteIngressMarkers(context.Background(), client, site, tc.legacy); (err == nil) != tc.ok {
				t.Fatal("unexpected legacy marker result", err)
			}
		})
	}
}

func TestSiteHomepageChecksLegacyNginxSettingsOnlyInCompatibilityMode(t *testing.T) {
	site := core.Site{
		ID: core.ID(), Domain: "historical.localhost", Status: "running", SettingsRevision: 8,
		Settings: core.SiteSettings{Domains: []string{"historical-alias.localhost"}},
	}
	original := core.Hash(legacyNginxHealthBody(site))
	client := &http.Client{Transport: siteTestTransport(func(r *http.Request) (*http.Response, error) {
		header := http.Header{}
		header.Set("X-Panel-Config", original)
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader("home")), Request: r}, nil
	})}
	if _, err := verifySiteHomepage(context.Background(), client, site, true); err != nil {
		t.Fatal(err)
	}
	if _, err := verifySiteHomepage(context.Background(), client, site, false); err == nil {
		t.Fatal("strict verification accepted a historical marker")
	}
	site.Settings.Domains = []string{"other-alias.localhost"}
	if _, err := verifySiteHomepage(context.Background(), client, site, true); err == nil {
		t.Fatal("verification accepted a different domain binding")
	}
}
