package core

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestWAFOperationLogPages(t *testing.T) {
	s := testStore(t)
	admin := accessUser(t, s, "operation-admin", "admin", nil)
	viewer := accessUser(t, s, "operation-viewer", "viewer", []string{"overview"})
	_, call, login := diskHostHTTPServer(t, s)
	ac, _ := login(admin.Username)
	vc, _ := login(viewer.Username)
	for _, engine := range []string{"nginx-waf", "apache-waf"} {
		path := "/api/software/" + engine + "/history"
		for i := 0; i < 61; i++ {
			state := "succeeded"
			if i%2 == 0 {
				state = "failed"
			}
			stamp := fmt.Sprintf("2026-12-15T01:%02d:00Z", i/2)
			if _, e := s.DB.Exec("INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", ID(), engine, "software_configure", state, ID(), stamp, stamp); e != nil {
				t.Fatal(e)
			}
		}
		if w := call("GET", path, "", vc, ""); w.Code != 403 {
			t.Fatal(w.Code)
		}
		get := func(suffix string, n int, more bool) []wafOperation {
			w := call("GET", path+suffix, "", ac, "")
			var v struct {
				Entries []wafOperation `json:"entries"`
				More    bool           `json:"has_more"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Entries) != n || v.More != more {
				t.Fatal(engine, suffix, w.Code, len(v.Entries), v.More)
			}
			return v.Entries
		}
		rows := append(get("", 50, true), get("?offset=50", 11, false)...)
		seen := map[string]bool{}
		for _, row := range rows {
			if seen[row.ID] {
				t.Fatal("page overlap")
			}
			seen[row.ID] = true
		}
		get("?state=failed&kind=software_configure&from=2026-12-15T01:00:00Z&to=2026-12-15T01:10:00Z", 10, false)
		for _, suffix := range []string{"?offset=-1", "?limit=0", "?limit=101", "?state=x", "?kind=unknown", "?state=failed&state=running", "?from=no", "?to=2026-12-15T01:00:00Z&from=2026-12-15T02:00:00Z"} {
			if call("GET", path+suffix, "", ac, "").Code != 400 {
				t.Fatal(suffix)
			}
		}
	}
}
