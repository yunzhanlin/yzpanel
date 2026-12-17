package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIndicatorLifecycle(t *testing.T) {
	s := testStore(t)
	u := accessUser(t, s, "owner", "admin", nil)
	limited := accessUser(t, s, "limited", "viewer", []string{"overview"})
	yes, no := true, false
	in := idsChange{Action: "add", List: "allow", Kind: "ip", Value: "::ffff:192.0.2.9", Revision: 1, Enabled: &yes}
	if _, err := s.changeIndicator(limited.ID, in); err == nil {
		t.Fatal("viewer write")
	}
	set, e := s.changeIndicator(u.ID, in)
	if e != nil || set.Rows[0].Value != "192.0.2.9" {
		t.Fatal(e)
	}
	if _, err := s.changeIndicator(u.ID, in); err == nil {
		t.Fatal("stale write")
	}
	in.Revision = 2
	if _, err := s.changeIndicator(u.ID, in); err == nil {
		t.Fatal("duplicate")
	}
	in.Kind = "domain"
	in.Value = "Example.TEST."
	in.List = "intel"
	in.Note = "case"
	set, e = s.changeIndicator(u.ID, in)
	if e != nil || len(set.matches([]string{"192.0.2.9"}, []string{Hash("ids-host-v1:example.test")})) != 2 {
		t.Fatal("match", e)
	}
	row := map[string]any{"source_ip": "192.0.2.9", "host_keys": []any{Hash("ids-host-v1:example.test")}}
	out := map[string]any{"events": map[string]any{"alerts": []any{row}}}
	a := &Server{Store: s}
	a.annotateIDS(context.Background(), u.ID, out)
	if row["host_keys"] != nil || len(row["indicators"].([]idsIndicator)) != 2 {
		t.Fatal("event annotation")
	}
	in.Action = "edit"
	in.ID = set.Rows[1].ID
	in.Revision = 3
	in.Value = "safe.test"
	set, e = s.changeIndicator(u.ID, in)
	if e != nil || len(set.matches(nil, []string{Hash("ids-host-v1:example.test")})) != 0 {
		t.Fatal(e)
	}
	set, e = s.changeIndicator(u.ID, idsChange{Action: "toggle", Revision: 4, ID: in.ID, Enabled: &no})
	if e != nil || set.Rows[1].Enabled {
		t.Fatal(e)
	}
	set, e = s.changeIndicator(u.ID, idsChange{Action: "delete", Revision: 5, ID: in.ID})
	if e != nil || len(set.Rows) != 1 {
		t.Fatal(e)
	}
	for _, bad := range []string{"*.test", "*.example.com", "https://safe.test", "bad.test:443", "127.0.0.1", "1.2.3.444", strings.Repeat("v", 64) + ".test"} {
		if _, e := normalizeIndicator("domain", bad); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestIDSScopedSync(t *testing.T) {
	s := testStore(t)
	u := accessUser(t, s, "owner", "admin", nil)
	a := Server{Store: s}
	token := Token()
	if err := s.setIDSSchedule(u.ID, 1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("INSERT INTO ids_sync_grant(id,digest,actor,expires,revision) VALUES(1,?,?,?,2)", Hash(token), u.ID, time.Now().Unix()+60); err != nil {
		t.Fatal(err)
	}
	call := func(secret, id string, want int) idsSyncView {
		method := "GET"
		body := ""
		if id != "" {
			method = "POST"
			body = fmt.Sprintf(`{"request_id":%q,"grant_id":%q,"revision":2}`, id, Hash(secret))
		}
		r := httptest.NewRequest(method, "/api/platform-maintenance/ids", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		a.idsSyncRequest(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
		var v idsSyncView
		if want == 200 {
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || strings.Contains(w.Body.String(), token) {
				t.Fatal("receipt")
			}
		}
		return v
	}
	call(Token(), "", 403)
	if call(token, "", 200).State != "ready" {
		t.Fatal("plan")
	}
	id := ID()
	if call(token, id, 200).State != "queued" {
		t.Fatal("queue")
	}
	call(token, ID(), 409)
	if _, err := s.DB.Exec("UPDATE ids_rule_schedule SET checked=?,result='已验签并缓存',sequence=8", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if call(token, id, 200).State != "verified" {
		t.Fatal("replay")
	}
	var n int
	if err := s.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE action='network.ids.sync'").Scan(&n); err != nil || n != 1 {
		t.Fatal("duplicate")
	}
	if err := s.setIDSSchedule(u.ID, 2, false); err != nil {
		t.Fatal(err)
	}
	call(token, id, 403)
}

func TestIDSTraffic(t *testing.T) {
	s := testStore(t)
	sample := func(at int, boot string, rx int) {
		t.Helper()
		_, err := s.DB.Exec(`INSERT INTO monitor_samples(sampled_at,state,boot_id,network_counters_json) VALUES(?,'ok',?,?)`, at, boot, fmt.Sprintf(`{"eth0":{"up":true,"rx":%d,"tx":10}}`, rx))
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(now int64, valid bool) {
		t.Helper()
		v, err := s.idsTraffic(now)
		if err != nil || len(v.Rows) != 1 {
			t.Fatal(v, err)
		}
		r := v.Rows[0]
		if valid && (r.In == nil || r.Out == nil || *r.In != 2 || *r.Out != 0) || !valid && (r.In != nil || r.Out != nil) {
			t.Fatal(r)
		}
	}
	sample(10, "boot1", 10)
	check(11, false)
	sample(20, "boot1", 30)
	check(21, true)
	check(150, false)
	sample(30, "boot1", 1)
	check(31, false)
	sample(40, "boot2", 21)
	check(41, false)
}

func TestIndicatorImport(t *testing.T) {
	s := testStore(t)
	u := accessUser(t, s, "owner", "admin", nil)
	in := idsChange{Revision: 1, Action: "import", List: "intel", Note: "QA", Values: []string{"192.0.2.1", "::ffff:192.0.2.1", "invalid/"}}
	if _, e := s.changeIndicator(u.ID, in); e == nil {
		t.Fatal("invalid accepted")
	}
	in.Values[2] = "EXAMPLE.org."
	set, e := s.changeIndicator(u.ID, in)
	if e != nil || set.Revision != 2 || len(set.Rows) != 2 || set.Rows[1].Value != "example.org" {
		t.Fatal(set, e)
	}
	in.Revision = 2
	if _, e = s.changeIndicator(u.ID, in); e == nil {
		t.Fatal("duplicate accepted")
	}
}
