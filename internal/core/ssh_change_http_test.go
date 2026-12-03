package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/sshconfig"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type sshHTTPFixture struct {
	t                      *testing.T
	s                      *Store
	a                      *Server
	actor, csrf, key       string
	cookie                 *http.Cookie
	current                SSHChangeStatus
	reads, writes, applies int
	lostReply              bool
	corrupt                func(*SSHChangeStatus)
	payloads               []string
	sequence               int
}

func sshHTTPTest(t *testing.T) *sshHTTPFixture {
	t.Helper()
	s := testStore(t)
	actor := ID()
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, actor, "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	f := &sshHTTPFixture{t: t, s: s, a: a, actor: actor, key: ID()}
	f.attachRoot()
	w := f.request("POST", "/api/login", map[string]any{"username": "admin", "password": "test-password-long"})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var auth accountSession
	json.Unmarshal(w.Body.Bytes(), &auth)
	f.csrf = auth.CSRF
	f.cookie = w.Result().Cookies()[0]
	return f
}
func (f *sshHTTPFixture) attachRoot() {
	f.a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var out SSHChangeStatus
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/security/ssh/change/") {
			f.reads++
			out = f.current
			if out.ID == "" {
				out = SSHChangeStatus{Phase: "none"}
			}
		} else if r.Method == "POST" {
			f.writes++
			raw, _ := io.ReadAll(r.Body)
			f.payloads = append(f.payloads, string(raw))
			switch r.URL.Path {
			case "/v1/security/ssh/apply":
				var in SSHChangeRequest
				if json.Unmarshal(raw, &in) != nil {
					f.t.Fatal(string(raw))
				}
				if f.current.ID == "" {
					f.applies++
					settings := in.Settings
					f.current = SSHChangeStatus{ID: in.ID, Owner: in.Actor, SourceRevision: in.SourceRevision, Phase: "pending_login", Pending: true, Settings: &settings, Deadline: time.Now().Add(300 * time.Second).Unix(), ConfirmationCommand: "PRIVATE-NONFIXED-COMMAND"}
				}
			case "/v1/security/ssh/commit":
				f.current.Phase = "committed"
				f.current.Pending = false
			case "/v1/security/ssh/rollback":
				f.current.Phase = "rolled_back"
				f.current.Pending = false
			default:
				f.t.Fatal("unexpected mutation", r.URL.Path)
			}
			out = f.current
			if f.lostReply {
				f.lostReply = false
				return nil, errors.New("committed to Root; reply dropped")
			}
		} else {
			f.t.Fatal("unexpected executor call", r.Method, r.URL.Path)
		}
		if f.corrupt != nil {
			f.corrupt(&out)
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
}
func (f *sshHTTPFixture) request(method, path string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://127.0.0.1:19100")
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.Header.Set("Idempotency-Key", f.key)
	f.sequence++
	r.RemoteAddr = fmt.Sprintf("198.51.100.%d:3456", f.sequence)
	if f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	w := httptest.NewRecorder()
	f.a.ServeHTTP(w, r)
	return w
}
func (f *sshHTTPFixture) input() map[string]any {
	return map[string]any{"password": "test-password-long", "code": "", "source_revision": strings.Repeat("a", 64), "settings": sshconfig.Settings{Ports: []int{2222}, PasswordAuthentication: "no", PubkeyAuthentication: "yes", PermitRootLogin: "prohibit-password", MaxAuthTries: 5}}
}
func (f *sshHTTPFixture) path() string { return "/api/security/ssh/change/" + f.key }
func (f *sshHTTPFixture) apply() {
	f.t.Helper()
	if w := f.request("POST", "/api/security/ssh/apply", f.input()); w.Code != 200 {
		f.t.Fatal(w.Code, w.Body.String())
	}
}
func (f *sshHTTPFixture) counts() (int, int) {
	var requests, audits int
	f.s.DB.QueryRow(`SELECT count(*) FROM security_ssh_requests`).Scan(&requests)
	f.s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action LIKE 'ssh.change.%'`).Scan(&audits)
	return requests, audits
}

func TestSSHChangeHTTPRequiresAuthenticationCSRFProofAndClosedInputs(t *testing.T) {
	for _, kind := range []string{"anonymous", "csrf", "password", "code", "id", "revision", "unknown", "settings"} {
		t.Run(kind, func(t *testing.T) {
			f := sshHTTPTest(t)
			in := f.input()
			want := 400
			switch kind {
			case "anonymous":
				f.cookie = nil
				want = 401
			case "csrf":
				f.csrf = "invalid"
				want = 403
			case "password":
				in["password"] = "wrong"
				want = 403
			case "code":
				in["password"] = ""
				in["code"] = "123456"
				want = 403
			case "id":
				f.key = "../bad"
				want = 409
			case "revision":
				in["source_revision"] = "not-reviewed"
				want = 409
			case "unknown":
				in["login_proof"] = map[string]any{"ready": true}
			case "settings":
				in["settings"] = sshconfig.Settings{Ports: []int{0}}
				want = 409
			}
			w := f.request("POST", "/api/security/ssh/apply", in)
			if w.Code != want || f.reads+f.writes != 0 {
				t.Fatal(kind, w.Code, w.Body.String(), f.reads, f.writes)
			}
			n, _ := f.counts()
			if n != 0 {
				t.Fatal("unauthorized intent persisted")
			}
		})
	}
	for _, role := range []string{"viewer", "operator", "limited"} {
		t.Run(role, func(t *testing.T) {
			f := sshHTTPTest(t)
			actual := role
			if role == "limited" {
				actual = "admin"
			}
			if _, err := f.s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,?,'[]')`, f.actor, actual); err != nil {
				t.Fatal(err)
			}
			if role == "limited" {
				f.s.DB.Exec(`INSERT INTO app_user_menus VALUES(?,'["overview"]',1)`, f.actor)
			}
			for _, x := range []struct{ method, path string }{{"POST", "/api/security/ssh/apply"}, {"GET", f.path()}, {"POST", f.path() + "/commit"}, {"POST", f.path() + "/rollback"}} {
				if w := f.request(x.method, x.path, f.input()); w.Code != 403 {
					t.Fatal(role, x.path, w.Code)
				}
			}
			if f.reads+f.writes != 0 {
				t.Fatal("unauthorized caller reached Root")
			}
		})
	}
}
func TestSSHChangeLostApplyReplyAndServerRestartNeverCreateAnotherChange(t *testing.T) {
	f := sshHTTPTest(t)
	f.lostReply = true
	if w := f.request("POST", "/api/security/ssh/apply", f.input()); w.Code != 503 {
		t.Fatal(w.Code)
	}
	n, audits := f.counts()
	if n != 1 || f.applies != 1 {
		t.Fatal(n, f.applies)
	}
	a, err := NewServer(f.s, Config{DataDir: f.a.Config.DataDir, WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	f.a = a
	f.attachRoot()
	w := f.request("GET", f.path(), nil)
	var out SSHChangeStatus
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != 200 || !out.Owned || out.Owner != "" || out.ID != f.key || strings.Contains(w.Body.String(), "PRIVATE") || out.ConfirmationCommand != "sudo /opt/panel/current/bin/panel-executor --ssh-confirm-login "+f.key {
		t.Fatal(w.Code, w.Body.String())
	}
	if n2, a2 := f.counts(); n2 != n || a2 != audits || f.writes != 1 {
		t.Fatal("GET changed state", n2, a2, f.writes)
	}
	f.apply()
	f.apply()
	if f.applies != 1 || f.writes != 1 {
		t.Fatal("replay invoked another Root apply", f.applies, f.writes)
	}
	if n, _ := f.counts(); n != 1 {
		t.Fatal(n)
	}
	for _, raw := range f.payloads {
		if strings.Contains(raw, "test-password-long") || strings.Contains(raw, `"code"`) || strings.Contains(raw, "login_proof") {
			t.Fatal("proof leaked to executor")
		}
	}
	var stored string
	if err := f.s.DB.QueryRow(`SELECT settings_json||observed_json FROM security_ssh_requests WHERE id=?`, f.key).Scan(&stored); err != nil || strings.Contains(stored, "password-long") {
		t.Fatal(stored, err)
	}
}
func TestSSHChangeOriginalBindingCannotBeReassigned(t *testing.T) {
	for _, kind := range []string{"settings", "revision", "actor"} {
		t.Run(kind, func(t *testing.T) {
			f := sshHTTPTest(t)
			f.apply()
			in := f.input()
			switch kind {
			case "settings":
				x := in["settings"].(sshconfig.Settings)
				x.Ports = []int{2201}
				in["settings"] = x
			case "revision":
				in["source_revision"] = strings.Repeat("b", 64)
			case "actor":
				if _, err := f.s.DB.Exec(`INSERT INTO users SELECT ?,'other',password_hash,created_at FROM users WHERE id=?`, ID(), f.actor); err != nil {
					t.Fatal(err)
				}
				login := f.request("POST", "/api/login", map[string]string{"username": "other", "password": "test-password-long"})
				if login.Code != 200 {
					t.Fatal(login.Code, login.Body.String())
				}
				var auth accountSession
				json.Unmarshal(login.Body.Bytes(), &auth)
				f.cookie = login.Result().Cookies()[0]
				f.csrf = auth.CSRF
			}
			w := f.request("POST", "/api/security/ssh/apply", in)
			want := 409
			if w.Code != want || f.writes != 1 {
				t.Fatal(w.Code, w.Body.String(), f.writes)
			}
		})
	}
	f := sshHTTPTest(t)
	f.apply()
	if _, err := f.s.reserveSSHChange(f.key, ID(), "other", strings.Repeat("a", 64), *f.current.Settings); err == nil {
		t.Fatal("another actor adopted original key")
	}
	if _, err := f.s.sshChangeIntent(f.key, ID()); err == nil {
		t.Fatal("another actor read original request")
	}
}
func TestSSHChangeHTTPCommitRequiresRecordedFreshLoginAndRollbackIsIdempotent(t *testing.T) {
	for _, operation := range []string{"commit", "rollback"} {
		t.Run(operation, func(t *testing.T) {
			f := sshHTTPTest(t)
			f.apply()
			proof := map[string]string{"password": "test-password-long", "code": ""}
			if operation == "commit" {
				if w := f.request("POST", f.path()+"/commit", proof); w.Code != 409 || f.writes != 1 {
					t.Fatal("committed without actual Root proof", w.Code)
				}
				f.current.ProofReady = true
			}
			w := f.request("POST", f.path()+"/"+operation, proof)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			want := "committed"
			if operation == "rollback" {
				want = "rolled_back"
			}
			var out SSHChangeStatus
			json.Unmarshal(w.Body.Bytes(), &out)
			if out.Phase != want || out.Pending {
				t.Fatal(out)
			}
			if w := f.request("POST", f.path()+"/"+operation, proof); w.Code != 200 {
				t.Fatal("terminal retry failed", w.Code, w.Body.String())
			}
			var observed string
			f.s.DB.QueryRow(`SELECT observed_json FROM security_ssh_requests WHERE id=?`, f.key).Scan(&observed)
			var labels []string
			json.Unmarshal([]byte(observed), &labels)
			if len(labels) != 3 {
				t.Fatal("replay duplicated audit", observed)
			}
			if operation == "commit" {
				if w := f.request("POST", f.path()+"/rollback", proof); w.Code != 409 {
					t.Fatal("committed outcome reversed", w.Code)
				}
			}
		})
	}
}
func TestSSHChangeHTTPRejectsMisboundOrUnknownReceipts(t *testing.T) {
	for _, kind := range []string{"id", "actor", "revision", "settings", "phase", "terminal-proof", "pending", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			f := sshHTTPTest(t)
			f.corrupt = func(out *SSHChangeStatus) {
				if out.Phase == "none" {
					return
				}
				switch kind {
				case "id":
					out.ID = ID()
				case "actor":
					out.Owner = ID()
				case "revision":
					out.SourceRevision = strings.Repeat("b", 64)
				case "settings":
					s := *out.Settings
					s.Ports = []int{99}
					out.Settings = &s
				case "phase":
					out.Phase = "success"
				case "terminal-proof":
					out.Phase = "committed"
					out.Pending = false
					out.ProofReady = false
				case "pending":
					out.Pending = false
				case "deadline":
					out.Deadline = 0
				}
			}
			w := f.request("POST", "/api/security/ssh/apply", f.input())
			if w.Code != 503 {
				t.Fatal(kind, w.Code, w.Body.String())
			}
			var labels string
			f.s.DB.QueryRow(`SELECT observed_json FROM security_ssh_requests WHERE id=?`, f.key).Scan(&labels)
			if labels != "[]" {
				t.Fatal("bad receipt audited as accepted", labels)
			}
		})
	}
}
func TestSSHChangeMissingKnownRootRecordAndAuditFailureCannotReplay(t *testing.T) {
	f := sshHTTPTest(t)
	f.apply()
	f.current = SSHChangeStatus{}
	if w := f.request("POST", "/api/security/ssh/apply", f.input()); w.Code != 503 || f.writes != 1 {
		t.Fatal("missing known recovery state re-created", w.Code, f.writes)
	}
	g := sshHTTPTest(t)
	g.apply()
	g.current.ProofReady = true
	if _, err := g.s.DB.Exec(`CREATE TRIGGER fail_ssh_audit BEFORE INSERT ON audit_logs WHEN NEW.action='ssh.change.observe' BEGIN SELECT RAISE(ABORT,'audit unavailable');END;`); err != nil {
		t.Fatal(err)
	}
	if w := g.request("POST", g.path()+"/commit", map[string]string{"password": "test-password-long"}); w.Code != 503 || g.writes != 1 {
		t.Fatal("commit executed before audit", w.Code, g.writes)
	}
}
func TestSSHChangeReservationAndMigrationAreAtomic(t *testing.T) {
	f := sshHTTPTest(t)
	if _, err := f.s.DB.Exec(`CREATE TRIGGER fail_ssh_request BEFORE INSERT ON audit_logs WHEN NEW.action='ssh.change.request' BEGIN SELECT RAISE(ABORT,'audit unavailable');END;`); err != nil {
		t.Fatal(err)
	}
	if w := f.request("POST", "/api/security/ssh/apply", f.input()); w.Code != 409 || f.writes != 0 {
		t.Fatal(w.Code, f.writes)
	}
	if n, _ := f.counts(); n != 0 {
		t.Fatal("un-audited intent committed")
	}
	var migrationCount int
	f.s.DB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=60`).Scan(&migrationCount)
	if migrationCount != 1 {
		t.Fatal(migrationCount)
	}
	before := f.input()["settings"].(sshconfig.Settings)
	if reflect.DeepEqual(before.Ports, []int{2222}) == false {
		t.Fatal("fixture mutated")
	}
	if err := MigrateSSHChangeRequests(f.s.DB, "invalid-time"); err == nil {
		t.Fatal("invalid migration time accepted")
	}
}

func TestSSHChangeHTTPRequiresAndConsumesConfiguredSecondFactor(t *testing.T) {
	f := sshHTTPTest(t)
	secret, _, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptAccountSecret(f.a.accountSecretKey, f.actor, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.DB.Exec(`INSERT INTO account_security(user_id,totp_secret,last_step) VALUES(?,?,-1) ON CONFLICT(user_id) DO UPDATE SET totp_secret=excluded.totp_secret,last_step=-1`, f.actor, encrypted); err != nil {
		t.Fatal(err)
	}
	in := f.input()
	if w := f.request("POST", "/api/security/ssh/apply", in); w.Code != 403 || f.reads+f.writes != 0 {
		t.Fatal("second factor omitted", w.Code)
	}
	in["code"] = hotp(secret, uint64(time.Now().Unix()/30), 6)
	if w := f.request("POST", "/api/security/ssh/apply", in); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := f.request("POST", "/api/security/ssh/apply", in); w.Code != 403 || f.writes != 1 {
		t.Fatal("used factor replayed", w.Code, f.writes)
	}
	for _, raw := range f.payloads {
		if strings.Contains(raw, in["code"].(string)) {
			t.Fatal("OTP forwarded to Root")
		}
	}
}
func TestSSHChangeConcurrentReservationPublishesOneAuditedIntent(t *testing.T) {
	f := sshHTTPTest(t)
	done := make(chan error, 12)
	settings := f.input()["settings"].(sshconfig.Settings)
	for range 12 {
		go func() {
			in, err := f.s.reserveSSHChange(f.key, f.actor, "admin", strings.Repeat("a", 64), settings)
			if err == nil && in.ID != f.key {
				err = errors.New("request identity changed")
			}
			done <- err
		}()
	}
	for range 12 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	requests, audits := f.counts()
	if requests != 1 || audits != 1 {
		t.Fatal("concurrent replay duplicated intent or audit", requests, audits)
	}
}
