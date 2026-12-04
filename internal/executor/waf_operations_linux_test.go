//go:build linux

package executor

import (
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/wafgeo"
)

func TestWAFRealNginxOperations(t *testing.T) {
	site := strings.Repeat("a", 32)
	regionID := ""
	regions, err := wafgeo.Catalogue()
	if err != nil {
		t.Fatal(err)
	}
	for _, region := range regions {
		if region.City == "Shanghai" {
			regionID = region.ID
			break
		}
	}
	if regionID == "" {
		t.Fatal("Shanghai city missing from the release")
	}
	prefixes, err := wafgeo.Prefixes([]string{regionID}, 100_000)
	if err != nil || len(prefixes) == 0 {
		t.Fatalf("Shanghai ranges: %d, %v", len(prefixes), err)
	}
	regionIP := prefixes[0].Addr().String()
	if country, err := wafgeo.Country(regionIP); err != nil || country != "CN" {
		t.Fatalf("regional address mapping: %q, %v", country, err)
	}
	cfg := core.DefaultWAFConfig()
	cfg.Policy.CCEnabled = false
	cfg.TrustedProxy = &core.WAFTrustedProxyConfig{
		Enabled: true, Header: "X-Forwarded-For", TrustedCIDRs: []string{"127.0.0.1/32"},
		AcknowledgeHeaderControl: true,
	}
	cfg.Operations = &core.WAFOperations{
		RegionRelease: wafgeo.Release,
		Regions: []core.WAFRegionalRule{{
			ID: strings.Repeat("b", 32), SiteID: site, Areas: []string{regionID}, Action: "block", Enabled: true,
		}},
	}
	start := time.Now().UTC().Truncate(time.Second)
	expires := start.Add(9 * time.Second)
	ipv4 := "192.0.2.20"
	ipv6 := "2001:db8:0:1::20"
	for _, addr := range []string{ipv4, ipv6, "192.0.2.21"} {
		id := strings.Repeat("d", 32)
		switch addr {
		case ipv4:
			id = strings.Repeat("e", 32)
		case ipv6:
			id = strings.Repeat("f", 32)
		}
		cfg.Operations.Bans = append(cfg.Operations.Bans, core.WAFTimedBan{
			ID: id, SiteID: site, IP: addr, ExpiresAt: expires.Format(time.RFC3339), Revoked: addr == "192.0.2.21",
		})
	}
	if _, err := core.DecodeWAFConfig(core.WAFSettings(cfg)); err != nil {
		t.Fatal(err)
	}
	fixture := wafTestNginxFixtureVersion(t, cfg, core.WAFOperationsVersion)
	call := func(host, ip string, expected int) {
		t.Helper()
		raw, _ := fixture.request(t, host, "/index.html", "127.0.0.1", map[string]string{"X-Forwarded-For": ip})
		if raw != expected {
			t.Fatalf("%s from %s: %d, want %d", host, ip, raw, expected)
		}
	}
	call("a.localhost", regionIP, http.StatusForbidden)
	call("b.localhost", regionIP, http.StatusOK)
	call("a.localhost", ipv4, http.StatusForbidden)
	call("a.localhost", netip.MustParseAddr(ipv6).StringExpanded(), http.StatusForbidden)
	call("b.localhost", ipv4, http.StatusOK)
	call("a.localhost", "192.0.2.21", http.StatusOK)
	if until := time.Until(expires.Add(200 * time.Millisecond)); until > 0 {
		time.Sleep(until)
	}
	call("a.localhost", ipv4, http.StatusOK)
	call("a.localhost", ipv6, http.StatusOK)
	call("a.localhost", regionIP, http.StatusForbidden)
	log, err := os.ReadFile(fixture.logPath)
	if err != nil || !strings.Contains(string(log), "temporary-ban") || !strings.Contains(string(log), "subnational") {
		t.Fatalf("expected native operation log reasons: %s, %v", log, err)
	}
}
