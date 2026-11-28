//go:build linux

package executor

import (
	"local/panel/internal/core"
	"strings"
	"testing"
)

func TestRenderPanelAccessSecurityBoundary(t *testing.T) {
	id := core.ID()
	out, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, CertificateID: id, AllowedCIDRs: []string{"10.0.0.1/8", "192.168.1.0/24"}, HTTPSEnabled: true, Revision: 7})
	if e != nil {
		t.Fatal(e)
	}
	for _, required := range []string{
		"listen 127.0.0.1:19443 ssl;",
		"listen [::1]:19443 ssl;",
		"server_name panel.localhost;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"ssl_session_tickets off;",
		"allow 127.0.0.1;",
		"allow ::1;",
		"allow 10.0.0.0/8;",
		"allow 192.168.1.0/24;",
		"deny all;",
		"proxy_set_header X-Forwarded-Proto https;",
		"/etc/panel/certificates/" + id + "/key.pem",
	} {
		if !strings.Contains(out, required) {
			t.Fatal("missing panel access directive", required)
		}
	}
	if _, e = renderPanelAccess(core.PanelAccess{Domain: "panel.localhost; include /etc/passwd", Port: 19443, HTTPSEnabled: false}); e == nil {
		t.Fatal("domain injection accepted")
	}
	if _, e = renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, CertificateID: id, AllowedCIDRs: []string{"127.0.0.1; deny all"}, HTTPSEnabled: true}); e == nil {
		t.Fatal("CIDR injection accepted")
	}
	disabled, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443})
	if e != nil || strings.Contains(disabled, "server {") {
		t.Fatal("disabled entry rendered a server", disabled, e)
	}
	changed, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19444, CertificateID: id, HTTPSEnabled: true})
	if e != nil || !strings.Contains(changed, "listen 127.0.0.1:19444 ssl;") {
		t.Fatal("alternate port not rendered", e)
	}
	for _, port := range []int{0, 80, 19100, 65536} {
		if _, e = renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: port}); e == nil {
			t.Fatalf("invalid port %d accepted", port)
		}
	}
}

func TestRenderPublicHTTPEntryGate(t *testing.T) {
	entry := "aB3dE5fG7h"
	out, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: entry})
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out, "\n  deny all;\n") || strings.Contains(out, "\n  allow ") {
		t.Fatal("empty public whitelist unexpectedly restricted access", out)
	}
	for _, required := range []string{"listen 0.0.0.0:27727;", "server_name 192.0.2.10;", "location = /" + entry, "return 302 /" + entry + "/;", "location ^~ /" + entry + "/", "location / { return 404; }", "X-Panel-Connection public-http;", "proxy_set_header X-Real-IP $remote_addr;"} {
		if !strings.Contains(out, required) {
			t.Fatal("missing public HTTP gate", required)
		}
	}
	for _, required := range []string{"location ^~ /share/", "limit_except GET { deny all; }", "proxy_set_header Cookie \"\";", "proxy_set_header Authorization \"\";", "X-Panel-Connection public-share;"} {
		if !strings.Contains(out, required) {
			t.Fatal("share route missing boundary", required)
		}
	}
	preShare, e := renderPanelAccessPreShare(core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: entry})
	if e != nil || strings.Contains(preShare, "location ^~ /share/") {
		t.Fatal("historic renderer no longer exact", e)
	}
	if _, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: entry + "; include /etc/passwd"}); e == nil {
		t.Fatal("entry path injection accepted")
	}
	legacy := strings.Repeat("a", 32)
	if _, e := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: legacy}); e != nil {
		t.Fatal("existing entry cannot be rendered during rollback", e)
	}
}

func TestRenderPublicHTTPWhitelist(t *testing.T) {
	v := core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: "aB3dE5fG7h", AllowedCIDRs: []string{"192.0.2.17/24"}}
	out, e := renderPanelAccess(v)
	if e != nil {
		t.Fatal(e)
	}
	for _, required := range []string{"allow 127.0.0.1;", "allow ::1;", "allow 192.0.2.0/24;", "deny all;"} {
		if !strings.Contains(out, required) {
			t.Fatal("public whitelist missing", required)
		}
	}
	v.AllowedCIDRs = []string{"192.0.2.0/24; allow all"}
	if _, e = renderPanelAccess(v); e == nil {
		t.Fatal("HTTP-only CIDR injection accepted")
	}
}

func TestRenderPanelAccessOptionalDomain(t *testing.T) {
	v := core.PanelAccess{Port: 19443, HTTPEnabled: true, HTTPIP: "192.0.2.10", HTTPPort: 27727, HTTPEntry: "aB3dE5fG7h", AllowedCIDRs: []string{"192.0.2.0/24"}, Revision: 7}
	withoutDomain, err := renderPanelAccess(v)
	if err != nil {
		t.Fatal("IP-only HTTP required an unrelated HTTPS domain", err)
	}
	withDomain := v
	withDomain.Domain = "panel.localhost"
	expected, err := renderPanelAccess(withDomain)
	if err != nil || withoutDomain != expected {
		t.Fatal("omitting an unused HTTPS domain changed the HTTP security gate", err)
	}
	v.HTTPSEnabled, v.CertificateID = true, core.ID()
	if _, err := renderPanelAccess(v); err == nil {
		t.Fatal("HTTPS with no domain accepted")
	}
	v.HTTPSEnabled, v.HTTPEnabled, v.CertificateID = false, false, ""
	disabled, err := renderPanelAccess(v)
	if err != nil || strings.Contains(disabled, "server {") {
		t.Fatal("fully disabled, domainless access rendered a listener", disabled, err)
	}
	v.Domain = "bad; include /tmp/config"
	if _, err := renderPanelAccess(v); err == nil {
		t.Fatal("nonempty invalid domain bypassed validation")
	}
}
