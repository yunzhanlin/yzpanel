package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDailyReportOperationsUseExactObservationWindow(t *testing.T) {
	s := testStore(t)
	const from, to = "2026-12-03T09:00:00Z", "2026-12-04T09:00:00Z"
	for _, row := range []struct{ state, ts string }{
		{"denied", from}, {"rate_limited", "2026-12-03T09:00:01Z"},
		{"denied", to}, {"denied", "2026-12-04T09:00:01Z"}, {"success", to},
	} {
		if _, err := s.DB.Exec("INSERT INTO login_events(username,ip,result,created_at) VALUES('qa-user','192.0.2.1',?,?)", row.state, row.ts); err != nil {
			t.Fatal(err)
		}
	}
	id := ID()
	if _, err := s.DB.Exec(`INSERT INTO mariadb_registered_backups
		VALUES(?,?,?,'qa-db','qa-instance','mariadb-11.8.9',7,?,?,'scheduled')`, id, ID(), ID(), Hash(id), to); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO mariadb_schedule_backups SELECT id,database_id,instance_id,database_name,instance_name,release_id,bytes,sha256,created_at
		FROM mariadb_registered_backups WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	s.readDailyReportOperations(t.Context(), from, to, out)
	if out[dailyReportRejectedLoginKey] != 2 || out[dailyReportRegisteredBackupsKey] != 1 {
		t.Fatal("wrong time range or double-counted an artifact", out)
	}
	for _, entry := range []struct {
		day     string
		fetched map[string]any
	}{
		{"2026-12-04", out}, {"2026-12-03", map[string]any{"sites": 0}},
	} {
		summary, err := outboundDailyReportSummary(entry.day, entry.fetched)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(summary)
		if err != nil || strings.Contains(string(wire), "qa-user") || strings.Contains(string(wire), "qa-db") || strings.Contains(string(wire), "192.0.2.1") {
			t.Fatal("private source fields entered the delivery payload", err)
		}
		if entry.day == "2026-12-04" &&
			(!strings.Contains(string(wire), `"panel_login_denied_24h":2`) || !strings.Contains(string(wire), `"registered_backups_24h":1`)) {
			t.Fatal("verified living report lost summary fields", string(wire))
		}
		if entry.day == "2026-12-03" && (strings.Contains(string(wire), dailyReportRejectedLoginKey) || strings.Contains(string(wire), dailyReportRegisteredBackupsKey)) {
			t.Fatal("legacy report invented a count", string(wire))
		}
	}
}
