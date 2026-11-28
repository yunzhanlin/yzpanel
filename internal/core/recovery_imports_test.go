package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoveryImportMetadataAndPermissions(t *testing.T) {
	v := RecoveryImport{ID: ID(), Name: "original.prset.age", Bytes: 10, SHA256: Hash("cipher"), State: "receiving"}
	if !ValidRecoveryImport(v) {
		t.Fatal("valid identity rejected")
	}
	for _, kind := range []string{"name", "size", "hash", "progress", "state"} {
		bad := v
		switch kind {
		case "name":
			bad.Name = "../original.prset.age"
		case "size":
			bad.Bytes = RecoveryImportMax + 1
		case "hash":
			bad.SHA256 = "xyz"
		case "progress":
			bad.Received = 11
		case "state":
			bad.State = "restored"
		}
		if ValidRecoveryImport(bad) {
			t.Fatal(kind)
		}
	}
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
	calls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.Path != "/v1/recovery-imports" {
			t.Fatal(r.Method, r.URL.Path)
		}
		var in RecoveryImport
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ID != v.ID || in.Bytes != v.Bytes || in.SHA256 != v.SHA256 {
			t.Fatal("identity drift")
		}
		in.CreatedAt, in.UpdatedAt = Now(), Now()
		raw, _ := json.Marshal(in)
		return &http.Response{StatusCode: 202, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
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
	raw, _ := json.Marshal(v)
	path := "/api/backups/recovery-imports"
	if w := request(path, string(raw), "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request(path, string(raw), "", cookie); w.Code != 403 || calls != before {
			t.Fatal("csrf", w.Code)
		}
		w := request(path, string(raw), auth.CSRF, cookie)
		want := 403
		if name == "admin" {
			want = 202
		}
		if w.Code != want {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if name != "admin" && calls != before {
			t.Fatal("restricted reached executor")
		}
	}
}

func TestRecoveryImportStageValidationRejectsApplyAndUnknownState(t *testing.T) {
	v := RecoveryImportStage{ID: ID(), State: "running", Phase: "authenticate", UpdatedAt: Now()}
	if !ValidRecoveryImportStage(v) {
		t.Fatal("valid pending state")
	}
	for _, kind := range []string{"applied", "state", "phase", "time"} {
		bad := v
		switch kind {
		case "applied":
			bad.DestinationApplied = true
		case "state":
			bad.State = "restored"
		case "phase":
			bad.Phase = "core"
		case "time":
			bad.UpdatedAt = "yesterday"
		}
		if ValidRecoveryImportStage(bad) {
			t.Fatal(kind)
		}
	}
	v.State, v.Phase, v.CollectionID, v.SnapshotSHA256, v.Schema, v.Architecture, v.Members, v.StagedFiles = "verified", "complete", ID(), Hash("snapshot"), 55, "amd64", 1, 3
	if !ValidRecoveryImportStage(v) {
		t.Fatal("valid staged report")
	}
	v.StagedFiles = 4
	if ValidRecoveryImportStage(v) {
		t.Fatal("member count differs")
	}
}

func TestRecoveryImportStageHTTPPermissionsAndNoSecretReflection(t *testing.T) {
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
	id := ID()
	calls := 0
	forged := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/recovery-imports/"+id+"/stage" || r.Method != "POST" {
			t.Fatal(r.Method, r.URL.Path)
		}
		var in struct {
			Passphrase string `json:"passphrase"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Passphrase != "private-import-stage-password" {
			t.Fatal("request changed")
		}
		out := RecoveryImportStage{ID: id, State: "running", Phase: "authenticate", UpdatedAt: Now(), DestinationApplied: forged}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 202, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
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
	path := "/api/backups/recovery-imports/" + id + "/stage"
	body := `{"passphrase":"private-import-stage-password"}`
	if w := request(path, body, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request(path, body, "", cookie); w.Code != 403 || calls != before {
			t.Fatal("csrf")
		}
		w := request(path, body, auth.CSRF, cookie)
		want := 403
		if name == "admin" {
			want = 202
		}
		if w.Code != want || strings.Contains(w.Body.String(), "private-import-stage-password") {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if name == "admin" {
			forged = true
			w = request(path, body, auth.CSRF, cookie)
			if w.Code != 409 {
				t.Fatal("forged apply accepted")
			}
		} else if calls != before {
			t.Fatal("restricted executor access")
		}
	}
}

func TestRecoveryImportBinaryUploadThroughCoreGuard(t *testing.T) {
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
	id := ID()
	payload := "binary\x00original\xff"
	digest := Hash(payload)
	calls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		got, e := io.ReadAll(r.Body)
		if e != nil || string(got) != payload || r.Method != "POST" || r.URL.Path != "/v1/recovery-imports/"+id+"/upload" || r.URL.Query().Get("offset") != "0" || r.URL.Query().Get("sha256") != digest || r.Header.Get("Content-Type") != "application/octet-stream" || r.ContentLength != int64(len(payload)) {
			t.Fatal("binary request changed")
		}
		return &http.Response{StatusCode: 202, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"state":"verifying"}`))}, nil
	})}}
	request := func(path, body, contentType, origin, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/backups/recovery-imports/" + id + "/upload?offset=0&sha256=" + digest
	if w := request(path, payload, "application/octet-stream", a.Config.Origin, "", nil); w.Code != 401 || calls != 0 {
		t.Fatal("anonymous upload", w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "application/json", a.Config.Origin, "", nil)
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request(path, payload, "application/octet-stream", a.Config.Origin, "", cookie); w.Code != 403 || calls != before {
			t.Fatal("csrf bypass", w.Code)
		}
		if w := request(path, payload, "application/octet-stream", "https://untrusted.invalid", auth.CSRF, cookie); w.Code != 403 || calls != before {
			t.Fatal("origin bypass", w.Code)
		}
		w := request(path, payload, "application/octet-stream", a.Config.Origin, auth.CSRF, cookie)
		want := 403
		if name == "admin" {
			want = 202
		}
		if w.Code != want {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if name != "admin" && calls != before {
			t.Fatal("restricted executor access")
		}
		if name == "admin" {
			for _, bad := range []string{"/api/backups/recovery-imports", "/api/backups/recovery-imports/" + id + "/stage", "/api/backups/recovery-imports/bad/upload", "/api/backups/recovery-imports/" + id + "/extra/upload"} {
				before = calls
				if w := request(bad, payload, "application/octet-stream", a.Config.Origin, auth.CSRF, cookie); w.Code != 415 || calls != before {
					t.Fatal("binary exception widened", bad, w.Code)
				}
			}
			before = calls
			if w := request(path, payload, "text/plain", a.Config.Origin, auth.CSRF, cookie); w.Code != 415 || calls != before {
				t.Fatal("wrong media type", w.Code)
			}
		}
	}
	if calls != 1 {
		t.Fatal("unexpected executor calls", calls)
	}
}

func TestRecoveryImportPrecheckHTTPPermissionsAndNoSecretReflection(t *testing.T) {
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
	id := ID()
	calls := 0
	forged := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/recovery-imports/"+id+"/precheck" || r.Method != "POST" {
			t.Fatal(r.Method, r.URL.Path)
		}
		var in struct {
			Passphrase string `json:"passphrase"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Passphrase != "private-import-stage-password" {
			t.Fatal("request changed")
		}
		out := RecoveryImportPrecheck{ID: id, State: "running", UpdatedAt: Now(), DestinationApplied: forged}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 202, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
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
	path := "/api/backups/recovery-imports/" + id + "/precheck"
	body := `{"passphrase":"private-import-stage-password"}`
	if w := request(path, body, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request(path, body, "", cookie); w.Code != 403 || calls != before {
			t.Fatal("csrf")
		}
		w := request(path, body, auth.CSRF, cookie)
		want := 403
		if name == "admin" {
			want = 202
		}
		if w.Code != want || strings.Contains(w.Body.String(), "private-import-stage-password") {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if name == "admin" {
			forged = true
			w = request(path, body, auth.CSRF, cookie)
			if w.Code != 409 {
				t.Fatal("forged apply accepted")
			}
		} else if calls != before {
			t.Fatal("restricted executor access")
		}
	}
}
