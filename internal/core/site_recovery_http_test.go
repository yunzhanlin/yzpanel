package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSiteRecoveryHTTPProtectsFrozenAttemptAndPersistsBeforeRootMutation(t *testing.T) {
	s, j, in := recoveryJob(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer"} {
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = s.DB.Exec(`INSERT INTO app_user_roles VALUES('viewer','viewer',?)`, `["`+j.SiteID+`"]`)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	rootReads, rootWrites := 0, 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			rootWrites++
			t.Error("HTTP handler mutated Root before durable Core queue")
		}
		rootReads++
		v := SiteApplyOperation{ID: in.AttemptID, JobID: j.ID, SiteID: j.SiteID, State: "needs_attention", CanRecover: true}
		raw, _ := json.Marshal(v)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	request := func(method, path, token string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", token)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(role string) (string, *http.Cookie) {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+role+`","password":"test-password-long"}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var auth map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &auth)
		return auth["csrf"], w.Result().Cookies()[0]
	}
	base := "/api/jobs/" + j.ID
	if w := request("GET", base+"/recovery", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	viewerToken, viewerCookie := login("viewer")
	if w := request("POST", base+"/recover", viewerToken, viewerCookie); w.Code != 403 || rootReads != 0 {
		t.Fatal("viewer admitted", w.Code)
	}
	token, cookie := login("admin")
	if w := request("POST", base+"/recover", "", cookie); w.Code != 403 || rootReads != 0 {
		t.Fatal("CSRF missing", w.Code)
	}
	if w := request("POST", base+"/retry", token, cookie); w.Code != 409 {
		t.Fatal("retry bypassed recovery", w.Code, w.Body.String())
	}
	current, _ := s.Job(j.ID)
	if current.Payload != j.Payload {
		t.Fatal("rejected retry erased original attempt")
	}
	if w := request("GET", base+"/recovery", token, cookie); w.Code != 200 || !strings.Contains(w.Body.String(), `"can_recover":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request("POST", base+"/recover", token, cookie); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	queued, _ := s.Job(j.ID)
	if !queued.RecoveryRequested || queued.State != "queued" {
		t.Fatal("recovery not durable", queued)
	}
	reads := rootReads
	if w := request("POST", base+"/recover", token, cookie); w.Code != 202 || rootReads != reads {
		t.Fatal("duplicate Core recovery readmitted Root", w.Code)
	}
	if rootWrites != 0 {
		t.Fatal("public handler submitted Root mutation")
	}
}
