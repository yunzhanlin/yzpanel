package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func readyExecutionPrecheck() RecoveryImportPrecheck {
	v := RecoveryImportPrecheck{ID: ID(), State: "complete", UpdatedAt: Now(), CollectionID: ID(), SnapshotSHA256: Hash("source"), SourceSchema: 55, SourceArchitecture: "amd64", TargetArchitecture: "amd64", TargetOS: "Debian 12", TargetCheckedAt: Now(), Phases: []string{"restore"}, ReadyToApply: true}
	for _, key := range []string{"architecture", "collection_scope", "schema", "mysql_plan", "mariadb_plan", "website_plan", "target_os", "target_database", "target_schema", "target_empty", "target_jobs", "runtime_versions", "restore_coordinator"} {
		v.Checks = append(v.Checks, RecoveryImportCheck{Code: key, Status: "pass", Detail: "verified"})
	}
	return v
}

func TestRecoveryExecutionReadinessRequiresAllIndependentChecks(t *testing.T) {
	v := readyExecutionPrecheck()
	if !ValidRecoveryImportPrecheck(v) || !RecoveryImportChecksPassed(v) {
		t.Fatal("complete plan refused")
	}
	for i := range v.Checks {
		bad := v
		bad.Checks = append([]RecoveryImportCheck{}, v.Checks...)
		bad.Checks = append(bad.Checks[:i], bad.Checks[i+1:]...)
		if ValidRecoveryImportPrecheck(bad) {
			t.Fatal("truncated plan accepted", i)
		}
		for _, status := range []string{"warning", "blocked"} {
			bad.Checks = append([]RecoveryImportCheck{}, v.Checks...)
			bad.Checks[i].Status = status
			if ValidRecoveryImportPrecheck(bad) {
				t.Fatal("non-passing plan ready", i, status)
			}
		}
	}
}

func TestRecoveryExecutionHTTPFullAuthoritySourceBindingAndUncertainty(t *testing.T) {
	s := testStore(t)
	for _, u := range []struct {
		name, role string
		menus      []string
	}{{"admin", "admin", nil}, {"viewer", "viewer", nil}, {"limited", "admin", []string{"system-tools"}}} {
		accessUser(t, s, u.name, u.role, u.menus)
	}
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if e != nil {
		t.Fatal(e)
	}
	id := ID()
	in := RecoveryExecutionRequest{id, Hash("source"), Now(), strings.Repeat("a", 64), "private-execution-fixture-password"}
	calls := 0
	forge := false
	lost := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var recorded int
		if err := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE actor='admin' AND action='recovery.import.execute' AND target=? AND result='requested'`, id).Scan(&recorded); err != nil || recorded != calls {
			t.Fatal("root dispatch preceded its durable actor record", recorded, calls, err)
		}
		var got RecoveryExecutionRequest
		if r.Method != "POST" || r.URL.Path != "/v1/recovery-imports/"+id+"/execute" || json.NewDecoder(r.Body).Decode(&got) != nil || got != in {
			t.Fatal("original execution binding changed")
		}
		if lost {
			return nil, io.ErrUnexpectedEOF
		}
		out := RecoveryRunStatus{ID: id, State: "queued", UpdatedAt: Now(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		if forge {
			out.ID = ID()
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 202, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	request := func(path, body, csrf string, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	body, _ := json.Marshal(in)
	path := "/api/backups/recovery-imports/" + id + "/execute"
	if w := request(path, string(body), "", nil, a.Config.Origin); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, name := range []string{"viewer", "limited", "admin"} {
		login := request("/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil, a.Config.Origin)
		var auth accountSession
		json.Unmarshal(login.Body.Bytes(), &auth)
		cookie := login.Result().Cookies()[0]
		before := calls
		for _, tc := range []struct{ csrf, origin string }{{"", a.Config.Origin}, {auth.CSRF, "http://untrusted.invalid"}} {
			if w := request(path, string(body), tc.csrf, cookie, tc.origin); w.Code != 403 || calls != before {
				t.Fatal("request forgery reached executor", w.Code)
			}
		}
		w := request(path, string(body), auth.CSRF, cookie, a.Config.Origin)
		want := 403
		if name == "admin" {
			want = 202
		}
		if w.Code != want {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if name != "admin" && calls != before {
			t.Fatal("limited authority reached root")
		}
		if name != "admin" {
			continue
		}
		for _, kind := range []string{"identity", "snapshot", "old-precheck", "future-precheck", "token", "password", "unknown"} {
			bad := in
			switch kind {
			case "identity":
				bad.ConfirmID = ID()
			case "snapshot":
				bad.SnapshotSHA256 = "invalid"
			case "old-precheck":
				bad.PrecheckCheckedAt = time.Now().Add(-16 * time.Minute).UTC().Format(time.RFC3339)
			case "future-precheck":
				bad.PrecheckCheckedAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
			case "token":
				bad.ProgressToken = "short"
			case "password":
				bad.Passphrase = "short"
			}
			raw, _ := json.Marshal(bad)
			if kind == "unknown" {
				raw = []byte(strings.TrimSuffix(string(raw), "}") + `,"command":"arbitrary"}`)
			}
			before = calls
			if w = request(path, string(raw), auth.CSRF, cookie, a.Config.Origin); w.Code != 400 || calls != before {
				t.Fatal(kind, w.Code)
			}
		}
		forge = true
		if w = request(path, string(body), auth.CSRF, cookie, a.Config.Origin); w.Code != 409 {
			t.Fatal("foreign receipt accepted")
		}
		forge = false
		lost = true
		before = calls
		w = request(path, string(body), auth.CSRF, cookie, a.Config.Origin)
		if w.Code != 409 || calls != before+1 {
			t.Fatal("uncertain execution retried")
		}
		if strings.Contains(w.Body.String(), in.Passphrase) || strings.Contains(w.Body.String(), in.ProgressToken) {
			t.Fatal("private input leaked")
		}
		if _, e := s.DB.Exec(`CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON audit_logs WHEN NEW.action='recovery.import.execute' AND NEW.result='requested' BEGIN SELECT RAISE(ABORT,'owned audit failure fixture'); END`); e != nil {
			t.Fatal(e)
		}
		before = calls
		if w = request(path, string(body), auth.CSRF, cookie, a.Config.Origin); w.Code != 500 || calls != before {
			t.Fatal("failed audit still dispatched recovery", w.Code, calls)
		}
	}
	var audit string
	s.DB.QueryRow(`SELECT group_concat(action||' '||target||' '||result,' ') FROM audit_logs`).Scan(&audit)
	if strings.Contains(audit, in.Passphrase) || strings.Contains(audit, in.ProgressToken) {
		t.Fatal("private input persisted in audit")
	}
}
