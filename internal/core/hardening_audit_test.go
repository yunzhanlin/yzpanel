package core

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
)

func TestHardeningAuditIncludesFileModeReceiptsAndSSHUnbanAcrossPages(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "hardening-audit-admin", "admin", nil)
	viewer := accessUser(t, store, "hardening-audit-viewer", "viewer", []string{"runtimes", "security"})
	_, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	log := func(action, target, result string) {
		t.Helper()
		if err := store.Audit(admin.Username, action, target, result); err != nil {
			t.Fatal(err)
		}
	}
	log("software.configure", "nginx-waf", "queued")
	log("security.fail2ban.unban", "nginx:192.0.2.10", "failed")
	log("software.install", "system-hardening", "queued")
	log("system-hardening.file-mode.requested", "/etc/sysctl.conf", Hash("observed"))
	log("system-hardening.file-mode.repaired", "/etc/sysctl.conf", "0645 → 0644")
	log("system-hardening.file-mode.repaired", "/srv/unrelated", "0645 → 0644")
	log("system-hardening.file-protect.verified", "/var/spool/cron/crontabs", "kernel")
	log("system-hardening.file-protect.verified", "/var/spool/cron/crontabs-hidden", "kernel")
	for range 50 {
		log("security.fail2ban.unban", "sshd:192.0.2.147", "success")
	}
	const path = "/api/software/system-hardening/operations"
	if w := call(http.MethodGet, path, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer returned %d", w.Code)
	}
	if w := call(http.MethodGet, path+"?before_id=1&before_id=2", "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous cursor returned %d", w.Code)
	}
	w := call(http.MethodGet, path, "", adminCookie, adminCSRF)
	var page struct {
		Entries []hardeningAuditEntry `json:"entries"`
		Next    string                `json:"next_before_id"`
	}
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Entries) != 50 {
		t.Fatalf("first page incomplete: HTTP %d, %d entries", w.Code, len(page.Entries))
	}
	for _, row := range page.Entries {
		if row.Action != "security.fail2ban.unban" || row.Target != "sshd:192.0.2.147" || row.Result != "success" {
			t.Fatalf("unexpected SSH audit entry: %+v", row)
		}
	}
	if page.Next != strconv.FormatInt(page.Entries[49].ID, 10) {
		t.Fatal("cursor does not identify the final shown entry")
	}
	w = call(http.MethodGet, path+"?before_id="+page.Next, "", adminCookie, adminCSRF)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Entries) != 4 ||
		page.Next != "" || page.Entries[0].Action != "system-hardening.file-protect.verified" ||
		page.Entries[0].Target != "/var/spool/cron/crontabs" || page.Entries[1].Action != "system-hardening.file-mode.repaired" ||
		page.Entries[1].Target != "/etc/sysctl.conf" || page.Entries[1].Result != "0645 → 0644" ||
		page.Entries[2].Action != "system-hardening.file-mode.requested" ||
		page.Entries[3].Action != "software.install" || page.Entries[3].Target != "system-hardening" ||
		page.Entries[3].Result != "queued" {
		t.Fatalf("history filtering or pagination failed: HTTP %d data %+v", w.Code, page)
	}
}

func TestHardeningAuditIncludesOnlyAcceptedLocalServiceDefinitions(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "hardening-audit-unit-admin", "admin", nil)
	_, call, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	for _, suffix := range []string{"owned@route.service", "owned@route.service.d", "owned@route.service.d/20-qa.conf",
		"panel-executor.service", "panel@target.service", "../foreign.service", "wrong.timer", "owned@route.service.d/../20-qa.conf",
		"panel.service.d", "panel.service.d/20-qa.conf", "owned@route.service.d/20-qa.txt", "owned@route.service.d/.hidden.conf"} {
		if err := store.Audit(admin.Username, "system-hardening.file-protect.verified", "/etc/systemd/system/"+suffix, "kernel"); err != nil {
			t.Fatal(err)
		}
	}
	w := call(http.MethodGet, "/api/software/system-hardening/operations", "", cookie, csrf)
	var report struct{ Entries []hardeningAuditEntry }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &report) != nil || len(report.Entries) != 3 ||
		report.Entries[0].Target != "/etc/systemd/system/owned@route.service.d/20-qa.conf" ||
		report.Entries[1].Target != "/etc/systemd/system/owned@route.service.d" ||
		report.Entries[2].Target != "/etc/systemd/system/owned@route.service" {
		t.Fatalf("service audit exceeded its allowed scope: %d %+v", w.Code, report)
	}
}
