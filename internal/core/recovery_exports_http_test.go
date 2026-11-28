package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecoveryExportHTTPPermissionsLostResponseAndSameIDResume(t *testing.T) {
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
	calls := 0
	var privilegedID string
	lost := true
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var out RecoveryExport
		if r.Method == "POST" {
			var in RecoveryExportRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Fatal(err)
			}
			if r.URL.Path != "/v1/recovery-exports" || in.Backup != b || !in.NativeWAF || in.Passphrase != "private-export-password" {
				t.Fatal("privileged request drift")
			}
			if privilegedID == "" {
				privilegedID = in.ID
			} else if in.ID != privilegedID {
				t.Fatal("lost response allocated another export")
			}
			if lost {
				lost = false
				return nil, errors.New("private-export-password uncertain response")
			}
			out = RecoveryExport{ID: in.ID, Backup: b, NativeWAF: true, State: "running", Phase: "native_engine", CreatedAt: Now(), UpdatedAt: Now()}
		} else {
			if r.URL.Path != "/v1/recovery-exports/"+privilegedID {
				t.Fatal("arbitrary privileged query", r.URL.Path)
			}
			out = RecoveryExport{ID: privilegedID, Backup: b, NativeWAF: true, State: "succeeded", Phase: "complete", Bytes: 1024, SHA256: Hash("set"), Format: "panel-recovery-set-v2", Members: 1, Components: 2, CreatedAt: Now(), UpdatedAt: Now()}
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	request := func(method, path, body, csrf, key string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	base := "/api/backups/recovery-exports"
	body := `{"snapshot_id":"` + b.ID + `","native_waf":true,"passphrase":"private-export-password"}`
	if w := request("POST", base, body, "", "key", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("POST", "/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", "", nil)
		if login.Code != 200 {
			t.Fatal(login.Body.String())
		}
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		if w := request("POST", base, body, "", "key", cookie); w.Code != 403 || calls != before {
			t.Fatal("CSRF bypass", w.Code)
		}
		if name != "admin" {
			if w := request("POST", base, body, auth.CSRF, "key", cookie); w.Code != 403 || calls != before {
				t.Fatal("access bypass", w.Code)
			}
			continue
		}
		w := request("POST", base, body, auth.CSRF, "key", cookie)
		if w.Code != 202 || strings.Contains(w.Body.String(), "private-export-password") {
			t.Fatal("lost response secret or wrong status", w.Code, w.Body.String())
		}
		var v RecoveryExport
		json.Unmarshal(w.Body.Bytes(), &v)
		if v.ID != privilegedID || v.State != "reserved" {
			t.Fatal(v)
		}
		if w = request("POST", base+"/"+v.ID+"/resume", `{"passphrase":"wrong-password-long"}`, auth.CSRF, "", cookie); w.Code != 409 {
			t.Fatal("wrong resume password", w.Code)
		}
		if w = request("POST", base+"/"+v.ID+"/resume", `{"passphrase":"private-export-password"}`, auth.CSRF, "", cookie); w.Code != 202 {
			t.Fatal(w.Body.String())
		}
		if w = request("GET", base+"/"+v.ID, "", "", "", cookie); w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &v)
		if v.State != "succeeded" || v.Components != 2 {
			t.Fatal(v)
		}
		before = calls
		if w = request("POST", base, body, auth.CSRF, "key", cookie); w.Code != 202 || calls != before {
			t.Fatal("completed replay called executor", w.Code)
		}
		if w = request("GET", base+"/not-valid", "", "", "", cookie); w.Code != 404 || calls != before {
			t.Fatal("invalid target reached executor", w.Code)
		}
	}
}

func TestRecoveryExportWorkerOnlyReconcilesOriginalIDAfterRestart(t *testing.T) {
	s := testStore(t)
	b := recoveryExportTestBackup(t, s)
	v, err := s.ReserveRecoveryExport(b.ID, false, "private-export-password", "worker-original", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := make(chan struct{}, 1)
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/recovery-exports/"+v.ID || r.Body != nil {
			t.Fatal("worker repeated private generation request")
		}
		out := v
		out.State, out.Phase, out.Bytes, out.SHA256, out.Format = "succeeded", "complete", 100, Hash("cipher"), "panel-recovery-set-v1"
		out.UpdatedAt = Now()
		raw, _ := json.Marshal(out)
		called <- struct{}{}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	done := make(chan struct{})
	go func() { RunRecoveryExportWorker(ctx, s, ex); close(done) }()
	select {
	case <-called:
	case <-time.After(8 * time.Second):
		t.Fatal("original task not reconciled")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		got, _ := s.RecoveryExport(v.ID)
		if got.State == "succeeded" {
			cancel()
			<-done
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("worker lost original completion")
}
