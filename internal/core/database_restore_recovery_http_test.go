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

	"golang.org/x/crypto/bcrypt"
)

type restoreRecoveryHTTPFixture struct {
	s                               *Store
	a                               *Server
	op                              DatabaseOperation
	req                             DatabaseRestoreRecoveryRequest
	root                            DatabaseRestoreRecoveryWorkStatus
	cookie                          *http.Cookie
	csrf, actor                     string
	reads, writes, capChecks        int
	rootUnavailable, runtimeChanged bool
}

func restoreRecoveryHTTPTest(t *testing.T) *restoreRecoveryHTTPFixture {
	t.Helper()
	s, op, req, root := recoveryControlFixture(t)
	actor := ID()
	hash, e := bcrypt.GenerateFromPassword([]byte("restore-proof-password-long"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec("INSERT INTO users VALUES(?,?,?,?)", actor, "admin", hash, Now()); e != nil {
		t.Fatal(e)
	}
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if e != nil {
		t.Fatal(e)
	}
	f := &restoreRecoveryHTTPFixture{s: s, a: a, op: op, req: req, root: root, actor: actor}
	// The real production route registration uses the installed-program check.
	// This package-private route fixture only substitutes that program attestor;
	// authentication, CSRF, menus, proof consumption and SQLite are production.
	m := http.NewServeMux()
	m.HandleFunc("POST /api/login", a.login)
	a.databaseRestoreRecoveryRoutesUsing(m, func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) {
		f.capChecks++
		v := *op.RestoreRuntime
		if f.runtimeChanged {
			v.ExecutorSHA256 = Hash("other installation")
		}
		return v, nil
	})
	a.mux = m
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			f.writes++
			t.Error("HTTP handler mutated Root")
			return nil, errors.New("forbidden")
		}
		f.reads++
		if f.rootUnavailable {
			return nil, errors.New("offline")
		}
		if r.URL.Path != "/v1/databases/jobs/"+op.JobID+"/restore-recovery" {
			t.Error("unexpected request", r.URL.Path)
		}
		raw, _ := json.Marshal(f.root)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	w := f.request("POST", "/api/login", map[string]any{"username": "admin", "password": "restore-proof-password-long"}, "", true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var auth accountSession
	if e = json.Unmarshal(w.Body.Bytes(), &auth); e != nil {
		t.Fatal(e)
	}
	f.csrf, f.cookie = auth.CSRF, w.Result().Cookies()[0]
	return f
}

func (f *restoreRecoveryHTTPFixture) request(method, path string, body any, key string, csrf bool) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	reader := ""
	if body != nil {
		reader = string(raw)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(reader))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:19100")
	r.Header.Set("Idempotency-Key", key)
	if f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	if csrf {
		r.Header.Set("X-CSRF-Token", f.csrf)
	}
	w := httptest.NewRecorder()
	f.a.ServeHTTP(w, r)
	return w
}

func (f *restoreRecoveryHTTPFixture) input() map[string]any {
	return map[string]any{"request_id": f.req.ID, "operation_SHA256": f.req.OperationSHA, "password": "restore-proof-password-long"}
}
func (f *restoreRecoveryHTTPFixture) path() string {
	return "/api/databases/jobs/" + f.op.JobID + "/restore-recovery"
}

func TestDatabaseRestoreRecoveryPublicJobAvoidsGenericSQLRetry(t *testing.T) {
	s, op, _, _ := recoveryControlFixture(t)
	j, e := s.Job(op.JobID)
	if e != nil || !j.WholeInstanceRestore {
		t.Fatal("single task lacks whole-instance recovery marker", e)
	}
	all, e := s.Jobs()
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, v := range all {
		if v.ID == op.JobID {
			found = v.WholeInstanceRestore
		}
	}
	if !found {
		t.Fatal("task list lost whole-instance recovery marker")
	}
	raw, _ := json.Marshal(j)
	if strings.Contains(string(raw), "restore_runtime") || strings.Contains(string(raw), op.RestoreRuntime.CoreSHA256) {
		t.Fatal("public summary leaked private operation instead of a boolean marker")
	}
}

func TestDatabaseRestoreRecoveryHTTPFreshProofPersistenceAndReadOnlyPolling(t *testing.T) {
	f := restoreRecoveryHTTPTest(t)
	if w := f.request("POST", f.path(), f.input(), f.req.ID, false); w.Code != 403 || f.reads != 0 {
		t.Fatal("missing CSRF reached Root", w.Code)
	}
	wrong := f.input()
	wrong["password"] = "wrong-proof"
	if w := f.request("POST", f.path(), wrong, f.req.ID, true); w.Code != 403 || f.reads != 0 {
		t.Fatal("wrong fresh proof admitted", w.Code)
	}
	before := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	if w := f.request("POST", f.path(), f.input(), f.req.ID, true); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if before != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") || f.writes != 0 {
		t.Fatal("HTTP recovery requeued SQL")
	}
	control, e := f.s.DatabaseRestoreRecoveryControl(f.req.ID)
	if e != nil || control.OriginalError != "first original failure" {
		t.Fatal(control, e)
	}
	controlsBefore := monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
	for i := 0; i < 3; i++ {
		w := f.request("GET", f.path(), nil, "", false)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if controlsBefore != monthlySQLRows(t, f.s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") {
		t.Fatal("GET polling refreshed history")
	}
	reads := f.reads
	f.rootUnavailable, f.runtimeChanged = true, true
	if w := f.request("POST", f.path(), f.input(), f.req.ID, true); w.Code != 202 || f.reads != reads {
		t.Fatal("same intent required offline Root or changed package", w.Code, w.Body.String())
	}
	another := f.input()
	another["request_id"] = ID()
	if w := f.request("POST", f.path(), another, another["request_id"].(string), true); w.Code != 202 || f.reads != reads {
		t.Fatal("another start became implicit new worker", w.Code)
	}
	if w := f.request("GET", f.path(), nil, "", false); w.Code != 200 || !strings.Contains(w.Body.String(), "status_error") {
		t.Fatal("offline status lost original history", w.Code, w.Body.String())
	}
	var raw string
	if e = f.s.DB.QueryRow("SELECT request||original_error||observation||completion||last_error FROM mysql_restore_recovery_requests WHERE id=?", f.req.ID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(raw, "restore-proof-password-long") || strings.Contains(monthlySQLRows(t, f.s.DB, "SELECT * FROM audit_logs"), "restore-proof-password-long") {
		t.Fatal("fresh proof persisted")
	}
}

func TestDatabaseRestoreRecoveryHTTPAdmissionRefusals(t *testing.T) {
	for _, kind := range []string{"anonymous", "viewer", "restricted-admin", "foreign-origin", "query", "unknown-field", "wrong-key", "changed-operation", "changed-runtime", "rate-limit"} {
		t.Run(kind, func(t *testing.T) {
			f := restoreRecoveryHTTPTest(t)
			in := f.input()
			path, key := f.path(), f.req.ID
			switch kind {
			case "anonymous":
				f.cookie = nil
			case "viewer":
				_, _ = f.s.DB.Exec("INSERT INTO app_user_roles VALUES(?,'viewer','[]')", f.actor)
			case "restricted-admin":
				_, _ = f.s.DB.Exec("INSERT INTO app_user_menus VALUES(?, '[\"databases\"]',1)", f.actor)
			case "query":
				path += "?force=1"
			case "unknown-field":
				in["program"] = "/tmp/untrusted"
			case "wrong-key":
				key = ID()
			case "changed-operation":
				in["operation_SHA256"] = Hash("other original")
			case "changed-runtime":
				f.runtimeChanged = true
			case "rate-limit":
				for i := 0; i < 8; i++ {
					bad := f.input()
					bad["password"] = "wrong"
					if w := f.request("POST", path, bad, key, true); w.Code != 403 {
						t.Fatal(w.Code)
					}
				}
			}
			var w *httptest.ResponseRecorder
			if kind == "foreign-origin" {
				raw, _ := json.Marshal(in)
				r := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
				r.Header.Set("Origin", "http://foreign.invalid")
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-CSRF-Token", f.csrf)
				r.AddCookie(f.cookie)
				w = httptest.NewRecorder()
				f.a.ServeHTTP(w, r)
			} else {
				w = f.request("POST", path, in, key, true)
			}
			if w.Code < 400 || f.reads != 0 || f.writes != 0 {
				t.Fatal("unsafe input reached Root", kind, w.Code, w.Body.String())
			}
			var count int
			if e := f.s.DB.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests").Scan(&count); e != nil || count != 0 {
				t.Fatal("rejected request persisted", e)
			}
			if kind == "rate-limit" && w.Code != 429 {
				t.Fatal("missing independent proof rate limit", w.Code)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryHTTPConfiguredOTPAndExplicitResume(t *testing.T) {
	f := restoreRecoveryHTTPTest(t)
	secret, _, e := newTOTPSecret()
	if e != nil {
		t.Fatal(e)
	}
	encrypted, e := encryptAccountSecret(f.a.accountSecretKey, f.actor, secret)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.DB.Exec("INSERT INTO account_security(user_id,totp_secret,last_step) VALUES(?,?,-1)", f.actor, encrypted); e != nil {
		t.Fatal(e)
	}
	in := f.input()
	if w := f.request("POST", f.path(), in, f.req.ID, true); w.Code != 403 || f.reads != 0 {
		t.Fatal("OTP omitted", w.Code)
	}
	in["code"] = hotp(secret, uint64(time.Now().Unix()/30), 6)
	if w := f.request("POST", f.path(), in, f.req.ID, true); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", f.path(), in, f.req.ID, true); w.Code != 403 {
		t.Fatal("OTP replayed", w.Code)
	}
	// Remove OTP only in this private fixture after verifying consumption; the
	// next explicit request still requires the current account password.
	if _, e = f.s.DB.Exec("DELETE FROM account_security WHERE user_id=?", f.actor); e != nil {
		t.Fatal(e)
	}
	old, e := f.s.DatabaseRestoreRecoveryControl(f.req.ID)
	if e != nil {
		t.Fatal(e)
	}
	f.root = controlWorkingStatus(f.op, f.req, "interrupted")
	old, e = f.s.ObserveDatabaseRestoreRecovery(old, f.root)
	if e != nil {
		t.Fatal(e)
	}
	resume := f.input()
	resume["request_id"], resume["after_worker"] = ID(), f.root.WorkerID
	if w := f.request("POST", f.path(), resume, resume["request_id"].(string), true); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	all, e := f.s.databaseRestoreRecoveryControls(f.op.JobID)
	if e != nil || len(all) != 2 || all[0].State != "interrupted" || all[1].Request.AfterWorker != f.root.WorkerID || f.writes != 0 {
		t.Fatal("explicit resume changed original worker or wrote Root", all, e)
	}
	for _, q := range []string{"SELECT request,observation,completion,last_error FROM mysql_restore_recovery_requests", "SELECT * FROM audit_logs"} {
		if strings.Contains(monthlySQLRows(t, f.s.DB, q), in["code"].(string)) {
			t.Fatal("OTP persisted")
		}
	}
}
