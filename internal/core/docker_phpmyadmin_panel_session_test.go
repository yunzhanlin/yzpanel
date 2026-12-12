package core

import (
	"testing"
	"time"
)

func TestPhpMyAdminPortalTicketAndSessionBindToExactPrivateSite(t *testing.T) {
	var gates phpMyAdminPortalSessions
	now := time.Unix(1790000000, 0)
	site := Site{ID: ID(), Domain: "pma.example.test", SettingsRevision: 23,
		Settings: SiteSettings{PhpMyAdminPanelProject: ID()}}
	owner := phpMyAdminPrincipal{
		User: ID(), PanelSession: Hash(Token()), Site: site.ID, Project: site.Settings.PhpMyAdminPanelProject,
		Domain: site.Domain, AccessRevision: 8, SiteRevision: site.SettingsRevision,
	}
	ticket, ok := gates.issue(owner, now)
	if !ok {
		t.Fatal("cannot issue grant")
	}
	other := site
	other.Domain = "elsewhere.example.test"
	if _, _, ok = gates.redeem(ticket, other, now); ok {
		t.Fatal("ticket escaped its exact HTTPS origin")
	}
	secret, grant, ok := gates.redeem(ticket, site, now)
	if !ok || secret == ticket || grant.Principal != owner || grant.Expires != now.Add(phpMyAdminPortalLife) {
		t.Fatal("ticket did not redeem to an independently scoped session")
	}
	if _, _, ok = gates.redeem(ticket, site, now); ok {
		t.Fatal("the same launch ticket was accepted twice")
	}
	if _, ok := gates.read(secret, site, now); !ok {
		t.Fatal("exact site session was not accepted")
	}
	site.SettingsRevision++
	if _, ok = gates.read(secret, site, now); ok {
		t.Fatal("site revision change did not close the session")
	}
	site.SettingsRevision--
	if _, ok = gates.read(secret, site, now.Add(phpMyAdminPortalLife)); ok {
		t.Fatal("expired session was accepted")
	}
	ticket, _ = gates.issue(owner, now)
	if _, _, ok = gates.redeem(ticket, site, now.Add(phpMyAdminTicketLife)); ok {
		t.Fatal("expired launch ticket was accepted")
	}
}
