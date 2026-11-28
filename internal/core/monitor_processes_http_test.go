package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMonitorProcessNetworkHTTPContractAndAuthorization(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "reader", "viewer", []string{"monitor"})
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	legacy := false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/monitor/processes" || r.URL.Query().Get("sort") != "network" {
			t.Fatal("sort lost on root boundary", r.Method, r.URL.String())
		}
		body := `{"processes":[{"pid":42,"name":"server","network_state":"measured","network_rx_rate":0,"network_tx_rate":null}],"tcp_connections":2,"network_scope":"persistent_established_tcp","cpu":{"logical_cores":2,"frequency_mhz":1000.222,"frequency_source":"proc_cpuinfo","sampled_at":"2026-10-25T10:00:00Z"}}`
		if legacy {
			body = `{"processes":[{"pid":42,"name":"legacy"}],"tcp_connections":2}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	req := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := req("/api/monitor/processes?sort=network", nil); w.Code != 401 || calls != 0 {
		t.Fatal("anonymous root sampling", w.Code, calls)
	}
	login := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"reader","password":"access-test-password-long"}`))
	login.Header.Set("Origin", a.Config.Origin)
	login.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, login)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	if w = req("/api/monitor/processes?sort=bad", cookie); w.Code != 400 || calls != 0 {
		t.Fatal("invalid sort reached root", w.Code, calls)
	}
	w = req("/api/monitor/processes?sort=network", cookie)
	var result struct {
		Processes []MonitorProcess `json:"processes"`
		Scope     string           `json:"network_scope"`
		CPU       *MonitorCPU      `json:"cpu"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Scope != "persistent_established_tcp" || len(result.Processes) != 1 || result.Processes[0].NetworkRXRate == nil || *result.Processes[0].NetworkRXRate != 0 || result.Processes[0].NetworkTXRate != nil {
		t.Fatal("nullable contract changed", w.Code, w.Body.String())
	}
	if result.CPU == nil || result.CPU.LogicalCores != 2 || result.CPU.FrequencyMHz == nil || *result.CPU.FrequencyMHz != 1000.222 || result.CPU.FrequencySource != "proc_cpuinfo" {
		t.Fatal("live CPU fields lost across executor/Core boundary", w.Body.String())
	}
	legacy = true
	w = req("/api/monitor/processes?sort=network", cookie)
	result.Processes = nil
	result.Scope = ""
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Code != 200 || result.Scope != "" || result.Processes[0].NetworkRXRate != nil || result.CPU != nil {
		t.Fatal("legacy response invented network values", w.Code, w.Body.String())
	}
}
