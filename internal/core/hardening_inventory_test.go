package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHardeningInventoryUsesUnscopedHostPermission(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "host-inventory-owner", "admin", nil)
	delegate := accessUser(t, store, "host-inventory-delegate", "admin", []string{"security"})
	server, request, login := diskHostHTTPServer(t, store)
	ownerCookie, ownerCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	calls := 0
	expectedView := "services"
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/software/system-hardening/inventory/"+expectedView || r.URL.RawQuery != "" || r.Body != nil {
			t.Fatalf("unexpected executor request %s %s", r.Method, r.URL)
		}
		body := `{"view":"` + expectedView + `","available":true,"checked_at":"2026-12-01T08:00:00Z","rows":[{"name":"ssh.service","active_state":"active"}]}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	const endpoint = "/api/software/system-hardening/inventory/"
	if w := request("GET", endpoint+"services", "", nil, ""); w.Code != 401 {
		t.Fatal("anonymous request reached the inventory", w.Code)
	}
	if w := request("GET", endpoint+"services", "", delegateCookie, delegateCSRF); w.Code != 403 {
		t.Fatal("delegated user reached the host inventory", w.Code)
	}
	if w := request("GET", "/api/me", "", delegateCookie, delegateCSRF); w.Code != 200 || !strings.Contains(w.Body.String(), `"host_admin":false`) {
		t.Fatal("delegated user displayed host audit controls", w.Code)
	}
	if w := request("GET", "/api/me", "", ownerCookie, ownerCSRF); w.Code != 200 || !strings.Contains(w.Body.String(), `"host_admin":true`) {
		t.Fatal("host administrator could not discover audit controls", w.Code)
	}
	if w := request("GET", endpoint+"network", "", ownerCookie, ownerCSRF); w.Code != 404 {
		t.Fatal("unavailable inventory view was accepted", w.Code)
	}
	if w := request("GET", endpoint+"services?name=ssh", "", ownerCookie, ownerCSRF); w.Code != 400 || calls != 0 {
		t.Fatal("unexpected executor dispatch", w.Code, calls)
	}
	w := request("GET", endpoint+"services", "", ownerCookie, ownerCSRF)
	if w.Code != 200 || calls != 1 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"ssh.service"`) {
		t.Fatal("native source could not be read", w.Code, calls)
	}
	for _, view := range []string{"sysv-startup", "ssh", "critical-files", "kernel-audit"} {
		expectedView = view
		before := calls
		if w := request("GET", endpoint+view, "", delegateCookie, delegateCSRF); w.Code != 403 || calls != before {
			t.Fatalf("delegated user reached host inventory %s: %d", view, w.Code)
		}
		if w := request("GET", endpoint+view, "", ownerCookie, ownerCSRF); w.Code != 200 || calls != before+1 ||
			!strings.Contains(w.Body.String(), `"view":"`+view+`"`) {
			t.Fatalf("administrator could not read host inventory %s: %d", view, w.Code)
		}
	}
	if _, err := store.DB.Exec(`INSERT INTO app_user_menus(user_id,menu_ids,revision) VALUES(?,'["security"]',2)`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", endpoint+"services", "", ownerCookie, ownerCSRF); w.Code != 403 || calls != 5 {
		t.Fatal("revoked user could still read the host inventory", w.Code, calls)
	}
}
