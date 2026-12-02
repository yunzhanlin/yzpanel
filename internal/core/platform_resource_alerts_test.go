package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestPlatformResourceRuleSustainedAlarmRecoveryAndReplacement(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	s, ctx := a.Store, context.Background()
	installation := ID()
	host := platformInput(t, a, "add")
	in := platformResourceRuleInput{Host: host.ResourceID, HostSHA: host.ExpectedSHA, Metric: "cpu", Threshold: 90, Hold: 30, Enabled: true}
	if err := s.savePlatformResourceRule(ctx, actor, installation, in, false); err != nil {
		t.Fatal(err)
	}
	get := func() platformResourceRule {
		rules, err := s.platformResourceRules(ctx, installation, platformResourceMetrics{})
		if err != nil || len(rules) != 1 {
			t.Fatal(rules, err)
		}
		return rules[0]
	}
	rule := get()
	base := time.Now().Unix()
	sample := func(offset, peerOffset int64, value *float64) {
		t.Helper()
		stamp := base + peerOffset
		if value == nil {
			stamp = 0
		}
		if err := s.evaluatePlatformResource(ctx, installation, rule, base+offset, stamp, value); err != nil {
			t.Fatal(err)
		}
	}
	alerts := func(state string, peak float64) {
		t.Helper()
		history, err := s.platformResourceHistory(ctx, installation, platformResourceHistoryQuery{}, platformResourceMetrics{})
		if err != nil {
			t.Fatal(err)
		}
		if state == "" && len(history) != 0 || state != "" && (len(history) != 1 || history[0].State != state || history[0].Peak != peak) {
			t.Fatalf("expected %s, peak %.1f: %+v", state, peak, history)
		}
	}
	sample(0, 0, nullable(98))
	sample(30, 0, nullable(98)) // Same original timestamp cannot complete the hold.
	alerts("", 0)
	sample(30, 30, nullable(92))
	alerts("active", 98)
	sample(60, 60, nullable(80))
	sample(90, 0, nil) // An unknown sample breaks the recovery hold.
	alerts("active", 98)
	sample(120, 120, nullable(79))
	alerts("active", 98)
	sample(150, 150, nullable(79))
	alerts("resolved", 98)
	var notices int
	if err := s.DB.QueryRow(`SELECT count(*) FROM notifications WHERE source='app:platform-resource'`).Scan(&notices); err != nil || notices != 1 {
		t.Fatalf("expected one incident notification, got %d: %v", notices, err)
	}

	if err := s.savePlatformResourceRule(ctx, actor, installation, rule.platformResourceRuleInput, true); err != nil {
		t.Fatal(err)
	}
	if err := s.savePlatformResourceRule(ctx, actor, installation, in, false); err != nil {
		t.Fatal(err)
	}
	if fresh := get(); fresh.ID == rule.ID || fresh.Revision != rule.Revision {
		t.Fatal("rule recreation did not exercise the original revision collision")
	}
	sample(180, 180, nullable(99))
	if fresh := get(); fresh.Value != nil || fresh.SampledAt != 0 {
		t.Fatal("an observation from the deleted rule touched its replacement")
	}
	if err := s.savePlatformResourceRule(ctx, actor, installation, rule.platformResourceRuleInput, false); err == nil {
		t.Fatal("stale rule save was accepted")
	}
	alerts("resolved", 98)
}

func TestPlatformResourceAPISavesAndPollsRegisteredHTTPSHost(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	installation := ID()
	ctx := context.Background()
	var calls atomic.Int32
	var loadRelease atomic.Bool
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/api/platform/agent" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("1", 64) {
			t.Error("worker did not use the registered read-only health protocol")
			w.WriteHeader(400)
			return
		}
		report := platformHealthFixture(time.Now())
		health := report["health"].(map[string]any)
		health["cpu_percent"] = 96.5
		health["cpu_available"] = true
		health["load"] = "1.25 / 2.50 / 104.75"
		health["load_1"] = 1.25
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	}))
	defer peer.Close()
	// Use only this test server's TLS trust. The product still checks its
	// normal transport, certificate identity, read token and response shape.
	original := http.DefaultTransport
	http.DefaultTransport = peer.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = original })
	register := platformInput(t, a, "add")
	register.URL = peer.URL
	if _, err := a.platformOperation(ctx, actor, "add", register); err != nil {
		t.Fatal(err)
	}
	other := AppModuleInput{ResourceID: "other-host", URL: "https://no-rule.invalid", Token: strings.Repeat("2", 64)}
	if _, err := a.platformOperation(ctx, actor, "add", other); err != nil {
		t.Fatal(err)
	}
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/app-modules/platform-ops" {
			return nil, fmt.Errorf("unexpected executor operation %s %s", r.Method, r.URL.Path)
		}
		version := PlatformMaintenanceFleetAppVersion
		if loadRelease.Load() {
			version = appcatalog.PlatformLoadAlertsVersion
		}
		raw, _ := json.Marshal(map[string]any{"status": SoftwareAppStatus{ID: "platform-ops",
			Installed: true, Healthy: true, Version: version, InstallationID: installation}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}}
	request := func(method, path string, input []byte, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(input))
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := request("POST", "/api/login", []byte(`{"username":"atomic-owner","password":"access-test-password-long"}`), nil, "")
	var session accountSession
	if login.Code != 200 || json.Unmarshal(login.Body.Bytes(), &session) != nil {
		t.Fatal("actual admin login", login.Code)
	}
	cookie := login.Result().Cookies()[0]
	path := "/api/app-modules/platform-ops/resource-alerts"
	host := platformInput(t, a, "add")
	in := platformResourceRuleInput{Host: host.ResourceID, HostSHA: host.ExpectedSHA,
		Metric: "cpu", Threshold: 90, Hold: 30, Enabled: true}
	body, _ := json.Marshal(struct {
		Installation string `json:"installation_id"`
		platformResourceRuleInput
	}{installation, in})
	loadInput := in
	loadInput.Metric, loadInput.Threshold = "load_15", 104
	loadBody, _ := json.Marshal(struct {
		Installation string `json:"installation_id"`
		platformResourceRuleInput
	}{installation, loadInput})
	if w := request("POST", path, loadBody, cookie, session.CSRF); w.Code != 409 {
		t.Fatal("older installed app accepted a load rule", w.Code)
	}
	if w := request("POST", path, body, cookie, "wrong-csrf"); w.Code != 403 {
		t.Fatal("missing CSRF rejection", w.Code)
	}
	if w := request("POST", path, body, cookie, session.CSRF); w.Code != 200 {
		t.Fatal("actual rules save failed", w.Code, w.Body.String())
	}
	if err := a.pollPlatformResourceAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	res := request("GET", path, nil, cookie, session.CSRF)
	var snapshot platformResourcePage
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &snapshot) != nil || len(snapshot.Hosts) != 2 ||
		len(snapshot.Rules) != 1 || snapshot.Rules[0].Value == nil || *snapshot.Rules[0].Value != 96.5 ||
		len(snapshot.History) != 0 || !snapshot.Rules[0].Bound || calls.Load() != 1 {
		t.Fatal("actual registered sample not preserved or unconfigured peer was read", res.Code, res.Body.String(), calls.Load())
	}
	loadRelease.Store(true)
	if w := request("POST", path, loadBody, cookie, session.CSRF); w.Code != 200 {
		t.Fatal("signed load capability could not save", w.Code, w.Body.String())
	}
	if err := a.pollPlatformResourceAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	res = request("GET", path, nil, cookie, session.CSRF)
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &snapshot) != nil || len(snapshot.Rules) != 2 ||
		snapshot.Rules[1].Metric != "load_15" || snapshot.Rules[1].Value == nil || *snapshot.Rules[1].Value != 104.75 ||
		calls.Load() != 2 {
		t.Fatal("raw load did not reach the rule from the registered HTTPS peer", res.Code, res.Body.String(), calls.Load())
	}
	loadRelease.Store(false)
	res = request("GET", path, nil, cookie, session.CSRF)
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &snapshot) != nil || len(snapshot.Rules) != 1 || snapshot.Rules[0].Metric != "cpu" {
		t.Fatal("older version exposed newer rules", res.Code, res.Body.String())
	}
	rm := platformInput(t, a, "remove")
	if _, err := a.platformOperation(ctx, actor, "remove", rm); err != nil {
		t.Fatal(err)
	}
	if err := a.pollPlatformResourceAlerts(ctx); err != nil || calls.Load() != 2 {
		t.Fatal("removed host was read by a retained rule", calls.Load(), err)
	}
	// Older alerts must be searchable after a host is removed and past the first page.
	retiredID := ID()
	insert := func(id, cohort, host, metric, state string, openedAt int64) {
		t.Helper()
		if _, err := a.Store.DB.Exec(`INSERT INTO platform_resource_alerts
(id,installation_id,host_id,host_sha,metric,threshold,peak,state,opened_at,closed_at)
VALUES(?,?,?,?,?,90,98,?,?,?)`, id, cohort, host, in.HostSHA, metric, state, openedAt, openedAt+31); err != nil {
			t.Fatal(err)
		}
	}
	insert(retiredID, installation, in.Host, "cpu", "retired", 60)
	insert(ID(), installation, in.Host, "cpu", "resolved", 90)
	insert(ID(), installation, in.Host, "load_15", "retired", 120)
	insert(ID(), ID(), in.Host, "cpu", "retired", 180)
	for i := range 102 {
		insert(ID(), installation, "other-host", "cpu", "resolved", int64(300+i))
	}
	res = request("GET", path, nil, cookie, session.CSRF)
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &snapshot) != nil || !snapshot.HistoryMore || len(snapshot.History) != 100 {
		t.Fatal("unfiltered history pagination", res.Code)
	}
	filter := "?history_host=" + in.Host + "&history_metric=cpu&history_state=retired"
	for _, page := range []struct {
		query string
		want  int
	}{
		{filter, 1},
		{filter + "&history_offset=1", 0},
		{"?history_host=" + in.Host + "&history_metric=load_15", 0},
	} {
		res = request("GET", path+page.query, nil, cookie, session.CSRF)
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &snapshot) != nil ||
			snapshot.HistoryMore || len(snapshot.History) != page.want ||
			(page.want == 1 && snapshot.History[0].ID != retiredID) {
			t.Fatalf("filtered history %q got %d %s", page.query, res.Code, res.Body.String())
		}
	}
	for _, query := range []string{
		"history_state=all", "history_metric=different", "history_host=UPPER",
		"history_metric=cpu&history_metric=disk", "history_offset=-1", "history_host=%FF",
	} {
		if res := request("GET", path+"?"+query, nil, cookie, session.CSRF); res.Code != 400 {
			t.Fatalf("invalid history filter %q accepted with status %d", query, res.Code)
		}
	}
}
