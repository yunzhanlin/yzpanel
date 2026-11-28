package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMonitorUtilizationHTTPPreservesNewSettingsForOldClientsAndRequiresRevision(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "admin", "admin", nil)
	accessUser(t, s, "reader", "viewer", []string{"monitor"})
	cfg, _ := s.MonitoringSettings()
	cfg.LoadThreshold = 3.5
	cfg.TCPThreshold = 777
	cfg.DiskIOThreshold = 81
	cfg.NetworkThreshold = 75
	cfg.NetworkBandwidthMbps = 100
	cfg.NetworkInterface = "eth0"
	saved, err := s.UpdateMonitoringSettings(cfg, "admin")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(name string) (*http.Cookie, string) {
		w := request("POST", "/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		if w.Code != 200 {
			t.Fatal("login", w.Code)
		}
		var result accountSession
		if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return w.Result().Cookies()[0], result.CSRF
	}
	cookie, csrf := login("admin")
	legacy := map[string]any{"retention_days": 7, "cpu_threshold": 70, "memory_threshold": 80, "disk_threshold": 90, "trigger_seconds": 30, "recovery_seconds": 30, "revision": saved.Revision}
	body, _ := json.Marshal(legacy)
	if w := request("PUT", "/api/monitor/settings", string(body), "wrong", cookie); w.Code != 403 {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	reader, readerCSRF := login("reader")
	if w := request("GET", "/api/monitor/settings", "", "", reader); w.Code != 200 {
		t.Fatal("viewer cannot inspect thresholds", w.Code)
	}
	if w := request("PUT", "/api/monitor/settings", string(body), readerCSRF, reader); w.Code != 403 {
		t.Fatal("viewer changed settings", w.Code)
	}
	if w := request("PUT", "/api/monitor/settings", string(body), csrf, cookie); w.Code != 200 {
		t.Fatal("legacy client rejected", w.Code, w.Body.String())
	}
	got, _ := s.MonitoringSettings()
	if got.LoadThreshold != 3.5 || got.TCPThreshold != 777 || got.DiskIOThreshold != 81 || got.NetworkThreshold != 75 || got.NetworkBandwidthMbps != 100 || got.NetworkInterface != "eth0" || got.CPUThreshold != 70 || got.Revision != saved.Revision+1 {
		t.Fatal("legacy PUT reset newer controls", got)
	}
	if w := request("PUT", "/api/monitor/settings", string(body), csrf, cookie); w.Code != 409 {
		t.Fatal("stale revision accepted", w.Code)
	}
	delete(legacy, "revision")
	body, _ = json.Marshal(legacy)
	if w := request("PUT", "/api/monitor/settings", string(body), csrf, cookie); w.Code != 409 {
		t.Fatal("omitted revision accepted", w.Code)
	}
	invalid := got
	invalid.NetworkInterface = "../eth0"
	body, _ = json.Marshal(invalid)
	if w := request("PUT", "/api/monitor/settings", string(body), csrf, cookie); w.Code != 409 {
		t.Fatal("invalid interface accepted", w.Code)
	}
	var count int
	if err = s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='monitor.settings'`).Scan(&count); err != nil || count != 2 {
		t.Fatal("rejected settings mutated/audited as successful", count, err)
	}
	w := request("GET", "/api/monitor/history?range=1h", "", "", cookie)
	var history map[string]json.RawMessage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &history) != nil || string(history["current"]) != "null" || len(history["generated_at"]) < 10 {
		t.Fatal("unknown current/response clock contract missing", w.Code, w.Body.String())
	}
}
