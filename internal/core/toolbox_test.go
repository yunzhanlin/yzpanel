package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLocalToolboxAccountIsolationAndBoundedSession(t *testing.T) {
	s := testStore(t)
	id, other := ID(), ID()
	hash, _ := bcrypt.GenerateFromPassword([]byte("old-password-fixture"), bcrypt.MinCost)
	for i, name := range []string{"admin", "operator"} {
		uid := id
		if i == 1 {
			uid = other
		}
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, uid, name, hash, Now()); err != nil {
			t.Fatal(err)
		}
	}
	s.DB.Exec(`INSERT INTO app_user_roles(user_id,role,site_ids)VALUES(?,'operator','[]')`, other)
	s.DB.Exec(`INSERT INTO account_security(user_id,totp_secret)VALUES(?,X'1234')`, id)
	before, _ := s.LocalToolbox("info", ToolboxRequest{})
	if len(before["usernames"].([]string)) != 1 {
		t.Fatal(before)
	}
	for _, action := range []string{"password", "username", "disable-totp", "session"} {
		if _, err := s.LocalToolbox(action, ToolboxRequest{Username: "operator", Value: "valid-new-pass"}); err == nil {
			t.Fatal("nonadmin accepted", action)
		}
	}
	proof, err := s.LocalToolbox("session", ToolboxRequest{Username: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	token := proof["token"].(string)
	var expiry int64
	if err = s.DB.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash=?`, Hash(token)).Scan(&expiry); err != nil || expiry > time.Now().Add(91*time.Second).Unix() {
		t.Fatal(err, expiry)
	}
	if _, err = s.LocalToolbox("revoke-session", ToolboxRequest{Value: token}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LocalToolbox("password", ToolboxRequest{Username: "admin", Value: "short"}); err == nil {
		t.Fatal("weak password")
	}
	if _, err = s.LocalToolbox("password", ToolboxRequest{Username: "admin", Value: "new-password-fixture"}); err != nil {
		t.Fatal(err)
	}
	var got []byte
	s.DB.QueryRow(`SELECT password_hash FROM users WHERE id=?`, id).Scan(&got)
	if bcrypt.CompareHashAndPassword(got, []byte("new-password-fixture")) != nil {
		t.Fatal("password not saved")
	}
	var n int
	s.DB.QueryRow(`SELECT count(*) FROM account_security WHERE user_id=? AND length(totp_secret)>0`, id).Scan(&n)
	if n != 1 {
		t.Fatal("password reset removed MFA")
	}
	s.DB.QueryRow(`SELECT password_hash FROM users WHERE id=?`, other).Scan(&got)
	if string(got) != string(hash) {
		t.Fatal("other account changed")
	}
	for _, name := range []string{"../escape", "admin;sh", "a", "operator"} {
		if _, err = s.LocalToolbox("username", ToolboxRequest{Username: "admin", Value: name}); err == nil {
			t.Fatal("bad or duplicate username", name)
		}
	}
	if _, err = s.LocalToolbox("username", ToolboxRequest{Username: "admin", Value: "new_admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LocalToolbox("disable-totp", ToolboxRequest{Username: "new_admin"}); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow(`SELECT count(*) FROM account_security WHERE user_id=?`, id).Scan(&n)
	if n != 0 {
		t.Fatal("MFA remains")
	}
	if _, err = s.LocalToolbox("anything", ToolboxRequest{}); err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestToolboxLoginLimitResetAuthAndScope(t *testing.T) {
	s := testStore(t)
	id := ID()
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, id, "admin", hash, Now())
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100"})
	if err != nil {
		t.Fatal(err)
	}
	a.attempts["login:127.0.0.1"] = []time.Time{time.Now()}
	a.attempts["terminal:127.0.0.1"] = []time.Time{time.Now()}
	proof, err := s.LocalToolbox("session", ToolboxRequest{Username: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, csrf string) int {
		r := httptest.NewRequest("POST", "http://127.0.0.1:19100/api/panel-access/login-limits/reset", strings.NewReader("{}"))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: "panel_session", Value: token})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	token, csrf := proof["token"].(string), proof["csrf"].(string)
	if call("", "") != 401 || call(token, "bad") != 403 || len(a.attempts) != 2 {
		t.Fatal("auth/CSRF bypass")
	}
	if call(token, csrf) != 200 || len(a.attempts) != 1 || a.attempts["terminal:127.0.0.1"] == nil {
		t.Fatal("scope not preserved")
	}
	s.DB.Exec(`INSERT INTO app_user_roles(user_id,role,site_ids)VALUES(?,'viewer','[]')`, id)
	if call(token, csrf) != 403 {
		t.Fatal("viewer accepted")
	}
	b, _ := json.Marshal(proof)
	if strings.Contains(string(b), "password") {
		t.Fatal("password in proof")
	}
}
