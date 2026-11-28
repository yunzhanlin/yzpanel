package core

import "testing"

func TestSiteControlsRejectInjectionAndUnsupportedCombinations(t *testing.T) {
	valid := SiteSettings{TrafficLimits: &SiteTrafficLimits{true, 300, 25, 512}, Hotlink: &SiteHotlink{true, []string{"jpg", "css"}, []string{"cdn.example.org", "*.trusted.example.org"}, true, 403}, DeniedPaths: []string{"/private", "/backup/data.sql"}, Compression: &SiteCompression{true, 6, 1024}, StaticCache: &SiteStaticCache{true, 3600}}
	if err := ValidateSiteSettings(valid, "site.example.org", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []SiteSettings{
		{TrafficLimits: &SiteTrafficLimits{true, 0, 1, 512}}, {TrafficLimits: &SiteTrafficLimits{true, 2, 3, 512}}, {TrafficLimits: &SiteTrafficLimits{true, 2, 1, -1}},
		{Hotlink: &SiteHotlink{true, []string{`jpg) {return 200;}`}, nil, true, 403}}, {Hotlink: &SiteHotlink{true, []string{"jpg"}, []string{"example.org;include /etc/passwd"}, true, 403}},
		{Hotlink: &SiteHotlink{true, []string{"jpg"}, nil, true, 302}}, {Hotlink: &SiteHotlink{true, []string{"jpg", "jpg"}, nil, true, 403}},
		{DeniedPaths: []string{"/"}}, {DeniedPaths: []string{"/private/../public"}}, {DeniedPaths: []string{"/private;$uri"}}, {DeniedPaths: []string{"/__panel_health_anything"}}, {DeniedPaths: []string{"/.well-known/acme-challenge"}},
		{Compression: &SiteCompression{true, 10, 1024}}, {StaticCache: &SiteStaticCache{true, 0}}, {StaticCache: &SiteStaticCache{true, 3600}, Mode: "proxy", ProxyURL: "http://127.0.0.1:18888"}, {StaticCache: &SiteStaticCache{true, 3600}, WebServer: "apache"},
	} {
		if err := ValidateSiteSettings(tc, "site.example.org", ""); err == nil {
			t.Fatalf("unsafe controls accepted: %+v", tc)
		}
	}
}
