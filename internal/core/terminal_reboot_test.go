package core

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type rebootHTTPFixture struct {
	t              *testing.T
	a              *Server
	s              *Store
	csrf           string
	cookie         *http.Cookie
	creates        atomic.Int32
	inputs         atomic.Int32
	reads          atomic.Int32
	closes         atomic.Int32
	createError    error
	inputError     error
	closeError     error
	inputHook      func()
	inputReply     map[string]bool
	createSnapshot *terminalSnapshot
}

func newRebootHTTPFixture(t *testing.T) *rebootHTTPFixture {
	t.Helper()
	s := testStore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, "test-admin", "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	f := &rebootHTTPFixture{t: t, a: a, s: s}
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var out any = map[string]bool{"ok": true}
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/terminal/root/sessions":
			f.creates.Add(1)
			if f.createError != nil {
				return nil, f.createError
			}
			out = terminalSnapshot{ID: ID(), User: "root", Running: true, Type: "xterm-256color"}
			if f.createSnapshot != nil {
				out = f.createSnapshot
			}
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/terminal/root/sessions/"):
			f.reads.Add(1)
			out = terminalSnapshot{ID: strings.TrimPrefix(r.URL.Path, "/v1/terminal/root/sessions/"), User: "root", Running: true}
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/input"):
			f.inputs.Add(1)
			if f.inputHook != nil {
				f.inputHook()
			}
			if f.inputError != nil {
				return nil, f.inputError
			}
			if f.inputReply != nil {
				out = f.inputReply
			}
		case r.Method == "DELETE":
			f.closes.Add(1)
			if f.closeError != nil {
				return nil, f.closeError
			}
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/resize"):
		default:
			t.Errorf("unexpected executor request: %s %s", r.Method, r.URL.Path)
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	w := f.request("POST", "/api/login", map[string]any{"username": "admin", "password": "test-password-long"}, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var me map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	f.csrf, f.cookie = me["csrf"], w.Result().Cookies()[0]
	return f
}

func (f *rebootHTTPFixture) request(method, path string, body any, token string) *httptest.ResponseRecorder {
	f.t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:19100")
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.Header.Set("X-Terminal-Token", token)
	if f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	w := httptest.NewRecorder()
	f.a.ServeHTTP(w, r)
	return w
}

func (f *rebootHTTPFixture) grant(purpose string) string {
	f.t.Helper()
	confirmation := "ROOT"
	if purpose == terminalHostRebootPurpose {
		confirmation = "REBOOT"
	}
	w := f.request("POST", "/api/terminal/elevated-grant", map[string]any{"password": "test-password-long", "confirmation": confirmation, "purpose": purpose}, "")
	if w.Code != 200 {
		f.t.Fatal(w.Code, w.Body.String())
	}
	var grant map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &grant); err != nil {
		f.t.Fatal(err)
	}
	if purpose != "" && grant["purpose"] != purpose {
		f.t.Fatal("purpose missing from response")
	}
	return grant["token"].(string)
}

func (f *rebootHTTPFixture) session(token string) string {
	f.t.Helper()
	w := f.request("POST", "/api/terminal/root/sessions", map[string]any{"cols": 100, "rows": 32}, token)
	if w.Code != 201 {
		f.t.Fatal(w.Code, w.Body.String())
	}
	var out terminalSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	return out.ID
}

func TestHostRebootPurposeHTTPAuditsBeforeFixedCommandAndRejectsReplay(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.inputHook = func() {
		var n int
		if err := f.s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='host.reboot.request' AND result='requested'`).Scan(&n); err != nil || n != 1 {
			t.Errorf("command reached executor before durable audit: %d %v", n, err)
		}
	}
	w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]any{"data": terminalHostRebootEncoded}, token)
	if w.Code != 200 || f.inputs.Load() != 1 {
		t.Fatal(w.Code, w.Body.String(), f.inputs.Load())
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]any{"data": terminalHostRebootEncoded}, token); w.Code != 409 {
		t.Fatal("replay accepted", w.Code, w.Body.String())
	}
	if f.inputs.Load() != 1 {
		t.Fatal("replay reached executor")
	}
	var n int
	if err := f.s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='host.reboot.command' AND result='submitted'`).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var audits string
	if err := f.s.DB.QueryRow(`SELECT group_concat(action||target||result,'|') FROM audit_logs`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(audits, token) || strings.Contains(audits, "test-password-long") || strings.Contains(audits, terminalHostRebootEncoded) {
		t.Fatal("secret or input payload leaked to audit")
	}
	host, _ := os.Hostname()
	if !strings.Contains(audits, host+":"+id) {
		t.Fatal("audit lacks host and request correlation")
	}
	w = f.request("GET", "/api/terminal/root/sessions/"+id, nil, token)
	var snapshot terminalSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil || snapshot.Purpose != terminalHostRebootPurpose {
		t.Fatal("read-only snapshot lost purpose", w.Code, w.Body.String())
	}
}

func TestHostRebootPurposeHTTPRejectsOtherCommandsAndExtraParameters(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	for _, payload := range []map[string]any{
		{"data": base64.StdEncoding.EncodeToString([]byte("id\r"))},
		{"data": terminalHostRebootEncoded + "\n"},
		{"data": terminalHostRebootEncoded, "command": "extra"},
		{"data": 42}, {},
	} {
		if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", payload, token); w.Code != 403 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if f.inputs.Load() != 0 {
		t.Fatal("invalid payload reached executor")
	}
}

func TestHostRebootPurposeHTTPCannotAdoptGeneralSessionOrBeAdopted(t *testing.T) {
	f := newRebootHTTPFixture(t)
	ordinary := f.grant("")
	generalID := f.session(ordinary)
	reboot := f.grant(terminalHostRebootPurpose)
	for _, action := range []struct {
		method, suffix string
		body           any
	}{
		{"GET", "", nil}, {"POST", "/input", map[string]any{"data": terminalHostRebootEncoded}},
		{"POST", "/resize", map[string]any{"cols": 100, "rows": 32}}, {"DELETE", "", nil},
	} {
		w := f.request(action.method, "/api/terminal/root/sessions/"+generalID+action.suffix, action.body, reboot)
		if w.Code != 403 {
			t.Fatal("purpose token adopted general session", w.Code)
		}
	}
	id := f.session(reboot)
	newGeneral := f.grant("")
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]any{"data": terminalHostRebootEncoded}, newGeneral); w.Code != 403 {
		t.Fatal("general token adopted purpose session", w.Code)
	}
	if w := f.request("GET", "/api/terminal/root/sessions/"+id, nil, reboot); w.Code != 200 {
		t.Fatal("revoked owned scope cannot read output", w.Code)
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]any{"data": terminalHostRebootEncoded}, reboot); w.Code != 403 {
		t.Fatal("superseded proof still sent reboot", w.Code)
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+generalID+"/input", map[string]any{"data": base64.StdEncoding.EncodeToString([]byte("pwd\r"))}, newGeneral); w.Code != 200 {
		t.Fatal("ordinary Root behavior regressed", w.Code, w.Body.String())
	}
	if f.inputs.Load() != 1 {
		t.Fatal("denied scope reached executor")
	}
}

func TestHostRebootPurposeHTTPCreationIsOnceEvenAfterCloseOrLostResponse(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "closed", true: "lost-response"}[lost], func(t *testing.T) {
			f := newRebootHTTPFixture(t)
			token := f.grant(terminalHostRebootPurpose)
			if lost {
				f.createError = errors.New("lost create response")
				if w := f.request("POST", "/api/terminal/root/sessions", map[string]int{"cols": 100, "rows": 32}, token); w.Code != 409 {
					t.Fatal(w.Code)
				}
			} else {
				id := f.session(token)
				if w := f.request("DELETE", "/api/terminal/root/sessions/"+id, nil, token); w.Code != 200 {
					t.Fatal(w.Code)
				}
			}
			if w := f.request("POST", "/api/terminal/root/sessions", map[string]int{"cols": 100, "rows": 32}, token); w.Code != 409 {
				t.Fatal("capability reused", w.Code, w.Body.String())
			}
			if f.creates.Load() != 1 {
				t.Fatal("allocated duplicate Root session")
			}
		})
	}
}

func TestHostRebootPurposeHTTPExpiredProofStillAllowsCleanupButNotInput(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.a.terminalMu.Lock()
	grant := f.a.terminalGrants[Hash(token)]
	grant.Expires = time.Now().Add(-time.Second)
	f.a.terminalGrants[Hash(token)] = grant
	f.a.terminalMu.Unlock()
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("DELETE", "/api/terminal/root/sessions/"+id, nil, token); w.Code != 200 {
		t.Fatal("expired owner cannot clean up", w.Code, w.Body.String())
	}
	if f.inputs.Load() != 0 {
		t.Fatal("expired capability reached executor")
	}
}

func TestHostRebootPurposeHTTPCancelFailureKeepsClosedIntent(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.closeError = errors.New("close response lost")
	if w := f.request("DELETE", "/api/terminal/root/sessions/"+id, nil, token); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 409 {
		t.Fatal("cancelled intent resurrected", w.Code, w.Body.String())
	}
	f.closeError = nil
	if w := f.request("DELETE", "/api/terminal/root/sessions/"+id, nil, token); w.Code != 200 {
		t.Fatal("owned cleanup cannot be checked again", w.Code, w.Body.String())
	}
	if f.inputs.Load() != 0 {
		t.Fatal("cancelled command sent")
	}
}

func TestHostRebootPurposeHTTPAuditFailureStopsCommand(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	if _, err := f.s.DB.Exec(`CREATE TRIGGER deny_reboot_audit BEFORE INSERT ON audit_logs WHEN NEW.action='host.reboot.request' BEGIN SELECT RAISE(FAIL,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token)
	if w.Code != 503 || f.inputs.Load() != 0 {
		t.Fatal("command ran without audit", w.Code, w.Body.String())
	}
}

func TestHostRebootPurposeHTTPAuthorizationAuditFailureDoesNotIssueCapability(t *testing.T) {
	f := newRebootHTTPFixture(t)
	if _, err := f.s.DB.Exec(`CREATE TRIGGER deny_reboot_proof BEFORE INSERT ON audit_logs WHEN NEW.action='host.reboot.authorize' BEGIN SELECT RAISE(FAIL,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/api/terminal/elevated-grant", map[string]string{"password": "test-password-long", "confirmation": "REBOOT", "purpose": terminalHostRebootPurpose}, "")
	if w.Code != 503 {
		t.Fatal(w.Code, w.Body.String())
	}
	f.a.terminalMu.Lock()
	defer f.a.terminalMu.Unlock()
	if len(f.a.terminalGrants) != 0 {
		t.Fatal("capability issued without audit")
	}
}

func TestHostRebootPurposeHTTPUnknownResultCannotReplay(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.inputError = errors.New("response lost after input")
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 502 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if f.inputs.Load() != 1 {
		t.Fatal("unknown result replayed")
	}
	var n int
	if err := f.s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='host.reboot.command' AND result='uncertain'`).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestHostRebootPurposeHTTPFalseAcknowledgementStaysUncertain(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.inputReply = map[string]bool{"ok": false}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 502 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 409 {
		t.Fatal(w.Code)
	}
	if f.inputs.Load() != 1 {
		t.Fatal("unconfirmed acknowledgement replayed")
	}
}

func TestHostRebootPurposeHTTPOutcomeAuditFailureDoesNotRepeatCommand(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	if _, err := f.s.DB.Exec(`CREATE TRIGGER deny_reboot_outcome BEFORE INSERT ON audit_logs WHEN NEW.action='host.reboot.command' BEGIN SELECT RAISE(FAIL,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 502 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 409 {
		t.Fatal(w.Code)
	}
	var n int
	if err := f.s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='host.reboot.request' AND result='requested'`).Scan(&n); err != nil || n != 1 || f.inputs.Load() != 1 {
		t.Fatal(n, err, f.inputs.Load())
	}
}

func TestHostRebootPurposeHTTPNewCoreRejectsOldCapabilityWithoutReplay(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.inputError = errors.New("response lost")
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 502 {
		t.Fatal(w.Code)
	}
	oldExecutor := f.a.Executor
	restarted, err := NewServer(f.s, f.a.Config)
	if err != nil {
		t.Fatal(err)
	}
	restarted.Executor = oldExecutor
	f.a = restarted
	if w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token); w.Code != 403 {
		t.Fatal("old capability revived", w.Code, w.Body.String())
	}
	if f.inputs.Load() != 1 {
		t.Fatal("Core reconstruction replayed command")
	}
}

func TestHostRebootPurposeHTTPMalformedRootSessionCannotReceiveCommand(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	f.createSnapshot = &terminalSnapshot{ID: ID(), User: "panel-task", Running: true}
	if w := f.request("POST", "/api/terminal/root/sessions", map[string]int{"cols": 100, "rows": 32}, token); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	if f.inputs.Load() != 0 || len(f.a.terminalSessions) != 0 {
		t.Fatal("wrong execution identity admitted")
	}
}

func TestHostRebootPurposeHTTPConcurrentInputHasOneExecutorCall(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	entered, release := make(chan struct{}), make(chan struct{})
	f.inputHook = func() { close(entered); <-release }
	done := make(chan int, 1)
	defer func() {
		close(release)
		select {
		case code := <-done:
			if code != 200 {
				t.Errorf("first accepted input failed: %d", code)
			}
		case <-time.After(2 * time.Second):
			t.Error("first input did not finish before fixture cleanup")
		}
	}()
	go func() {
		done <- f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token).Code
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("input did not reach executor")
	}
	second := make(chan int, 1)
	go func() {
		second <- f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token).Code
	}()
	select {
	case code := <-second:
		if code != 409 {
			t.Fatal("concurrent replay accepted", code)
		}
	case <-time.After(time.Second):
		t.Fatal("state lock held across executor RPC")
	}
	if f.inputs.Load() != 1 {
		t.Fatal("concurrent input duplicated")
	}
}

func TestHostRebootPurposeHTTPRejectsWrongConfirmationAndRestrictedScope(t *testing.T) {
	f := newRebootHTTPFixture(t)
	for _, item := range []struct {
		path, purpose, confirmation string
		status                      int
	}{
		{"/api/terminal/elevated-grant", terminalHostRebootPurpose, "ROOT", 403},
		{"/api/terminal/elevated-grant", "other-purpose", "ROOT", 400},
		{"/api/terminal/grant", terminalHostRebootPurpose, "REBOOT", 400},
	} {
		w := f.request("POST", item.path, map[string]string{"password": "test-password-long", "confirmation": item.confirmation, "purpose": item.purpose}, "")
		if w.Code != item.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if f.creates.Load() != 0 || f.inputs.Load() != 0 {
		t.Fatal("invalid proof reached executor")
	}
}

func TestHostRebootPurposeHTTPChangedHostDoesNotSend(t *testing.T) {
	f := newRebootHTTPFixture(t)
	token := f.grant(terminalHostRebootPurpose)
	id := f.session(token)
	f.a.terminalMu.Lock()
	grant := f.a.terminalGrants[Hash(token)]
	grant.Hostname = "another-host"
	f.a.terminalGrants[Hash(token)] = grant
	f.a.terminalMu.Unlock()
	w := f.request("POST", "/api/terminal/root/sessions/"+id+"/input", map[string]string{"data": terminalHostRebootEncoded}, token)
	if w.Code != 409 || f.inputs.Load() != 0 {
		t.Fatal(w.Code, w.Body.String())
	}
}
