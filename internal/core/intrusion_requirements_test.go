package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIntrusionRequirementsAuthorizedReadNeverQueues(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "allowed", "admin", []string{"runtimes", "security"})
	accessUser(t, s, "store-only", "admin", []string{"runtimes"})
	accessUser(t, s, "viewer", "viewer", nil)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	rootCalls := 0
	result := IntrusionRequirements{Format: 1, ImplementationVersion: IntrusionAppVersion, CheckedAt: Now(), State: "blocked", Code: "legacy-iptables", Detail: "需要受控迁移"}
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		rootCalls++
		if r.Method != "GET" || r.URL.Path != "/v1/software/intrusion-prevention/requirements" {
			t.Fatal("read became mutation", r.Method, r.URL.Path)
		}
		raw, _ := json.Marshal(result)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw))), Header: make(http.Header)}, nil
	})}}
	request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	endpoint := "/api/software/intrusion-prevention/requirements"
	if w := request("GET", endpoint, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	var allowed *http.Cookie
	for _, user := range []string{"store-only", "viewer", "allowed"} {
		w := request("POST", "/api/login", `{"username":"`+user+`","password":"access-test-password-long"}`, nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		cookie := w.Result().Cookies()[0]
		w = request("GET", endpoint, "", cookie)
		if user == "allowed" {
			allowed = cookie
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"code":"legacy-iptables"`) {
				t.Fatal(w.Code, w.Body.String())
			}
		} else if w.Code != 403 {
			t.Fatal(user, w.Code)
		}
	}
	if rootCalls != 1 {
		t.Fatal("unauthorized request reached Root", rootCalls)
	}
	result.State, result.Code = "passed", "legacy-iptables"
	if w := request("GET", endpoint, "", allowed); w.Code != 503 {
		t.Fatal("contradictory observation accepted", w.Code, w.Body.String())
	}
	var jobs int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&jobs); err != nil || jobs != 0 {
		t.Fatal("read enqueued job", jobs, err)
	}
}

func TestIntrusionMigrationRequirementsRejectContradictoryResponse(t *testing.T) {
	out := IntrusionRequirements{Format: 1, ImplementationVersion: IntrusionAppVersion, CheckedAt: Now(), State: "blocked", Code: "legacy-iptables", Detail: "legacy"}
	for _, scenario := range []struct{ configuration, kernel, valid bool }{
		{false, false, true}, {true, false, true}, {true, true, true}, {false, true, false},
	} {
		out.Migration = &IntrusionMigrationRequirements{ConfigurationChecked: scenario.configuration, KernelChecked: scenario.kernel, Detail: "检查结果"}
		if validIntrusionRequirements(out) != scenario.valid {
			t.Fatal(out)
		}
	}
	out.Migration = &IntrusionMigrationRequirements{ConfigurationChecked: true, KernelChecked: true, Detail: "检查结果"}
	out.State, out.Code = "passed", "supported-runtime"
	if validIntrusionRequirements(out) {
		t.Fatal("migration observation unlocked normal install")
	}
	out.State, out.Code = "blocked", "legacy-iptables"
	out.Migration.Detail = ""
	if validIntrusionRequirements(out) {
		t.Fatal("missing migration detail accepted")
	}
}

func TestIntrusionMigrationRequirementsCannotAuthorizeInstallation(t *testing.T) {
	baseline := IntrusionRequirements{Format: 1, ImplementationVersion: IntrusionAppVersion, CheckedAt: Now(), State: "blocked", Code: "legacy-iptables", Detail: "legacy", Migration: &IntrusionMigrationRequirements{ConfigurationChecked: true, KernelChecked: true, Detail: "checked"}}
	if !validIntrusionRequirements(baseline) {
		t.Fatal("complete blocked observation rejected")
	}
	for _, change := range []func(*IntrusionRequirements){
		func(v *IntrusionRequirements) { v.State, v.Code = "passed", "supported-runtime" },
		func(v *IntrusionRequirements) { v.Migration.ConfigurationChecked = false },
		func(v *IntrusionRequirements) { v.Migration.Detail = "" },
		func(v *IntrusionRequirements) { v.Migration.Detail = strings.Repeat("x", 1025) },
	} {
		v := baseline
		migration := *baseline.Migration
		v.Migration = &migration
		change(&v)
		if validIntrusionRequirements(v) {
			t.Fatal("contradictory migration accepted", v)
		}
	}
}

func TestIntrusionMigrationStartupObservationRetainsLegacyUnknown(t *testing.T) {
	out := IntrusionRequirements{Format: 1, ImplementationVersion: IntrusionAppVersion, CheckedAt: Now(), State: "blocked", Code: "legacy-iptables", Detail: "legacy"}
	for _, configuration := range []bool{false, true} {
		for _, kernel := range []bool{false, true} {
			no, yes := false, true
			for _, startup := range []*bool{nil, &no, &yes} {
				out.Migration = &IntrusionMigrationRequirements{ConfigurationChecked: configuration, KernelChecked: kernel, Detail: "只读检查", StartupChecked: startup}
				want := (!kernel || configuration) && (startup == nil || !*startup || configuration && kernel)
				if validIntrusionRequirements(out) != want {
					t.Fatal("contradictory or missing startup observation", out.Migration)
				}
			}
		}
	}
}
