package core

import "testing"

func TestPhpMyAdminHTTPSRequiresDedicatedTLSProxyAndExactPort(t *testing.T) {
	const port = 18081
	original := Site{ID: ID(), Slug: "qa-pma-https", Domain: "pma.example.test", Status: "running",
		Settings: SiteSettings{
			PublicIngress: true, Mode: "proxy", WebServer: "nginx", ProxyPreserveHost: true,
			ProxyURL: "http://127.0.0.1:18081", TLS: &SiteTLS{CertificateID: ID(), Redirect: true},
		},
	}
	if !PhpMyAdminMatchesHTTPSProxy(original, port) || !distinctPhpMyAdminHTTPSDomain(original, "panel.example.test", "localhost:19100") {
		t.Fatal("the registered public HTTPS proxy did not match its own phpMyAdmin instance")
	}
	if PhpMyAdminMatchesHTTPSProxy(original, port+1) {
		t.Fatal("the proxy matched a different phpMyAdmin instance")
	}
	for _, change := range []func(*Site){
		func(site *Site) { site.Status = "stopped" },
		func(site *Site) { site.Settings.PublicIngress = false },
		func(site *Site) { site.Settings.TLS = nil },
		func(site *Site) { site.Settings.TLS = &SiteTLS{CertificateID: original.Settings.TLS.CertificateID} },
		func(site *Site) { site.Settings.ProxyPreserveHost = false },
		func(site *Site) { site.Settings.ProxyURL += "/other" },
		func(site *Site) { site.Settings.LoadBalanceDomain = "other.example.test" },
	} {
		site := original
		change(&site)
		if PhpMyAdminMatchesHTTPSProxy(site, port) {
			t.Fatal("accepted a site without the required TLS and upstream binding")
		}
	}
	if distinctPhpMyAdminHTTPSDomain(original, "panel.example.test", "PMA.example.test:19443") {
		t.Fatal("accepted the active panel host")
	}
	original.Settings.Domains = []string{"panel.example.test"}
	if distinctPhpMyAdminHTTPSDomain(original, "panel.example.test", "localhost:19100") {
		t.Fatal("accepted the registered admin hostname as an alias")
	}
}
