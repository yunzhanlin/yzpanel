package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoveryExportPreviewPermissionsPasswordIdentityAndNoApply(t *testing.T) {
	s := testStore(t)
	for _, u := range []struct {
		name, role string
		menus      []string
	}{{"admin", "admin", nil}, {"viewer", "viewer", nil}, {"limited", "admin", []string{"runtimes"}}} {
		accessUser(t, s, u.name, u.role, u.menus)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	b := recoveryExportTestBackup(t, s)
	v, err := s.ReserveRecoveryExport(b.ID, false, "private-preview-password", "preview-original", "admin")
	if err != nil {
		t.Fatal(err)
	}
	v.State, v.Phase, v.Bytes, v.SHA256, v.Format = "succeeded", "complete", 100, Hash("cipher"), "panel-recovery-set-v1"
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	v, _ = s.RecoveryExport(v.ID)
	calls := 0
	tamper := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.Path != "/v1/recovery-exports/"+v.ID+"/preview" {
			t.Fatal("unexpected privileged operation", r.Method, r.URL.Path)
		}
		var in RecoveryExportPreviewRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Export != v || in.Passphrase != "private-preview-password" {
			t.Fatal("preview binding changed")
		}
		out := RecoveryExportPreview{ExportID: v.ID, CollectionID: ID(), Format: v.Format, Scope: "managed-public-websites-and-registered-SQL-with-control-metadata", Schema: b.Schema, Architecture: b.Arch, SnapshotSHA256: b.SHA256, PlainBytes: 1, CipherBytes: v.Bytes, CipherSHA256: v.SHA256, Authenticated: true, Limitations: []string{"scope"}}
		if tamper {
			out.DestinationWritten = true
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	request := func(path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/backups/recovery-exports/" + v.ID + "/preview"
	body := `{"passphrase":"private-preview-password"}`
	if w := request(path, body, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		if login.Code != 200 {
			t.Fatal(login.Body.String())
		}
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request(path, body, "", cookie); w.Code != 403 || calls != before {
			t.Fatal("csrf", w.Code)
		}
		if name != "admin" {
			if w := request(path, body, auth.CSRF, cookie); w.Code != 403 || calls != before {
				t.Fatal("permissions", w.Code)
			}
			continue
		}
		if w := request(path, `{"passphrase":"wrong-password-long"}`, auth.CSRF, cookie); w.Code != 409 || calls != before {
			t.Fatal("wrong password reached executor")
		}
		w := request(path, body, auth.CSRF, cookie)
		if w.Code != 200 || strings.Contains(w.Body.String(), "private-preview-password") {
			t.Fatal(w.Code, w.Body.String())
		}
		tamper = true
		w = request(path, body, auth.CSRF, cookie)
		if w.Code != 409 {
			t.Fatal("claimed apply accepted", w.Body.String())
		}
	}
	got, _ := s.RecoveryExport(v.ID)
	if got != v {
		t.Fatal("preview changed task")
	}
	var secrets int
	s.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE result LIKE '%private-preview-password%'").Scan(&secrets)
	if secrets != 0 {
		t.Fatal("password in audit")
	}
}
