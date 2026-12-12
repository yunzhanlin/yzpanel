package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestUserAuditFilterHTTPExactActorStableCursorAndMenu(t *testing.T) {
	server, owner, target := appUserTransactionFixture(t)
	delegated := accessUser(t, server.Store, "panel-only-admin", "admin", []string{"panel-access"})
	login := func(user identity) *http.Cookie {
		t.Helper()
		payload, _ := json.Marshal(map[string]string{"username": user.Username, "password": "access-test-password-long"})
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", server.Config.Origin)
		result := httptest.NewRecorder()
		server.ServeHTTP(result, req)
		if result.Code != http.StatusOK || len(result.Result().Cookies()) == 0 {
			t.Fatalf("fixture login for %s returned %d", user.Username, result.Code)
		}
		return result.Result().Cookies()[0]
	}
	cookie, delegatedCookie := login(owner), login(delegated)
	for i := 0; i < 52; i++ {
		if err := server.Store.Audit(target.Username, "site.update", strconv.Itoa(i), "queued"); err != nil {
			t.Fatal(err)
		}
		if err := server.Store.Audit(target.Username+"-other", "site.update", "other-account", "queued"); err != nil {
			t.Fatal(err)
		}
	}
	request := func(query string, session *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/audit"+query, nil)
		if session != nil {
			req.AddCookie(session)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		return w
	}
	type entry struct {
		ID     int64
		Actor  string
		Target string
	}
	type page struct {
		Actor   string
		Entries []entry
		Next    string `json:"next_before_id"`
	}
	query := "?actor=" + url.QueryEscape(target.Username)
	decode := func(response *httptest.ResponseRecorder) page {
		t.Helper()
		var out page
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(response.Body.Bytes(), &out) != nil || out.Actor != target.Username {
			t.Fatalf("scoped logs request failed: %d", response.Code)
		}
		for _, row := range out.Entries {
			if row.Actor != target.Username {
				t.Fatalf("unexpected account emitted: %q", row.Actor)
			}
		}
		return out
	}
	first := decode(request(query, cookie))
	if len(first.Entries) != 50 || first.Entries[0].Target != "51" || first.Entries[49].Target != "2" ||
		first.Next != strconv.FormatInt(first.Entries[49].ID, 10) {
		t.Fatal("incorrect initial page")
	}
	if err := server.Store.Audit(target.Username, "site.update", "newer-record", "queued"); err != nil {
		t.Fatal(err)
	}
	second := decode(request(query+"&before_id="+first.Next, cookie))
	if len(second.Entries) != 2 || second.Entries[0].Target != "1" || second.Entries[1].Target != "0" || second.Next != "" {
		t.Fatal("concurrent insert shifted the visited page")
	}
	for _, invalid := range []string{"?before_id=1", query + "&actor=someone", query + "&before_id=-1", query + "&other=1"} {
		if got := request(invalid, cookie).Code; got != http.StatusBadRequest {
			t.Fatalf("malformed scope %q returned %d", invalid, got)
		}
	}
	if got := request(query, delegatedCookie).Code; got != http.StatusForbidden {
		t.Fatalf("audit menu boundary returned %d", got)
	}
	if got := request(query, nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("anonymous audit request returned %d", got)
	}
	legacy := request("", cookie)
	var entries []entry
	if legacy.Code != http.StatusOK || json.Unmarshal(legacy.Body.Bytes(), &entries) != nil || len(entries) < 104 {
		t.Fatal("unfiltered log response shape changed")
	}
	t.Log("authenticated SQLite exact-actor audit, 50-row cursor, concurrent append, denied audit menu and legacy list passed")
}
