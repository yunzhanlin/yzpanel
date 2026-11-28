package executor

import (
	"local/panel/internal/core"
	"net/http"
	"strings"
	"testing"
)

func TestSiteControlZonesAreSharedAcrossTLSAndAliasesAndRemovedWhenDisabled(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "limits.example.org", Settings: core.DefaultSiteSettings(core.SiteSettings{Domains: []string{"alias.example.org"}, TrafficLimits: &core.SiteTrafficLimits{Enabled: true, Concurrent: 10, PerIP: 2, RateKB: 512}, StaticCache: &core.SiteStaticCache{Enabled: true, Seconds: 3600}, TLS: &core.SiteTLS{CertificateID: core.ID(), Redirect: true}})}
	out, err := renderSiteConfig(site, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"limit_conn_zone $server_name", "limit_conn_zone $binary_remote_addr", "map \"$uri|$upstream_status|$http_authorization\""} {
		if strings.Count(out, want) != 1 {
			t.Fatal("duplicated or missing HTTP declaration", want)
		}
	}
	if !strings.Contains(out, "server_name limits.example.org alias.example.org;") {
		t.Fatal("aliases lost")
	}
	if strings.Index(out, "limit_conn_zone") > strings.Index(out, "server {") {
		t.Fatal("zone emitted inside TLS server")
	}
	if !strings.HasPrefix(out, "# managed by panel; site="+site.ID+"\n") {
		t.Fatal("WAF/recovery ownership header moved")
	}
	withBody, err := renderWAFBodySite(out, site.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := renderWAFBodySite(withBody, site.ID, false)
	if err != nil || restored != out {
		t.Fatal("WAF body ownership roundtrip changed controls", err)
	}
	withCC, err := renderWAFCCSite(out, site.ID, "observe", true)
	if err != nil {
		t.Fatal("connection controls confused with WAF request limiter", err)
	}
	if !strings.Contains(withCC, "limit_conn_zone") || !strings.Contains(withCC, "limit_req_dry_run on;") {
		t.Fatal("WAF CC dropped independent controls")
	}
	site.Settings.TrafficLimits = nil
	site.Settings.StaticCache = nil
	out, err = renderSiteConfig(site, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"limit_conn", "limit_rate", "$p_" + site.ID + "_c"} {
		if strings.Contains(out, unwanted) {
			t.Fatal("disabled control remained", unwanted)
		}
	}
}

func TestSiteHotlinkProbeUsesOwnRefererWithoutChangingOrdinaryRequests(t *testing.T) {
	site := core.Site{Domain: "probe.example.org"}
	request, _ := http.NewRequest("GET", "http://127.0.0.1/", nil)
	setSiteProbeReferer(request, site)
	if request.Header.Get("Referer") != "" {
		t.Fatal("ordinary request changed")
	}
	site.Settings.Hotlink = &core.SiteHotlink{Enabled: true, Extensions: []string{"php"}, Status: 403}
	setSiteProbeReferer(request, site)
	if request.Header.Get("Referer") != "http://probe.example.org/" {
		t.Fatal("own PHP probe rejected by empty referer policy")
	}
	site.Settings.TLS = &core.SiteTLS{CertificateID: core.ID()}
	setSiteProbeReferer(request, site)
	if request.Header.Get("Referer") != "https://probe.example.org/" {
		t.Fatal("TLS probe identity lost")
	}
}
