package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSiteDiagnosisHistorySnapshotsBatchBindingAndDigest(t *testing.T) {
	panel, owner := platformTransactionFixture(t)
	ctx := context.Background()
	first, second := ID(), ID()
	newReport := func(id, domain string) map[string]any {
		return map[string]any{
			"site_id": id, "domain": domain, "path": "/status/",
			"checked_at": "2026-12-02T00:00:01Z", "checks": map[string]any{"http": map[string]any{"status": 200}},
		}
	}
	check := func(result any, want bool) []string {
		t.Helper()
		fields := result.(map[string]any)
		if fields["history_saved"] != want {
			t.Fatalf("unexpected preservation result: %+v", fields)
		}
		ids, _ := fields["history_ids"].([]string)
		return ids
	}
	request := AppModuleInput{SiteID: first}
	snapshot := newReport(first, "site-one.example")
	origin, _ := json.Marshal(snapshot)
	ids := check(panel.withSiteDiagnosisHistory(ctx, "run", request, snapshot), true)
	if len(ids) != 1 || !ValidID(ids[0]) {
		t.Fatal("wrong original archive ID", ids)
	}
	duplicate := check(panel.withSiteDiagnosisHistory(ctx, "run", request, newReport(first, "site-one.example")), true)
	if len(duplicate) != 1 || duplicate[0] != ids[0] {
		t.Fatal("same observed report duplicated", duplicate)
	}
	batch := func(id string) map[string]any {
		return map[string]any{"diagnoses": []map[string]any{
			{"site_id": first, "error": "fixture missing target"},
			{"site_id": id, "report": newReport(id, "site-two.example")},
		}}
	}
	request.SiteIDs = []string{first, second}
	check(panel.withSiteDiagnosisHistory(ctx, "diagnosis-batch", request, batch(first)), false)
	next := check(panel.withSiteDiagnosisHistory(ctx, "diagnosis-batch", request, batch(second)), true)
	if len(next) != 1 || next[0] == ids[0] {
		t.Fatal("a partial result did not preserve precisely the valid site report", next)
	}
	sites, err := panel.Store.siteDiagnosisHistorySites(ctx)
	if err != nil || len(sites) != 2 || sites[0].ID != first || sites[1].ID != second {
		t.Fatalf("history filters required an active site or omitted original identities: %+v %v", sites, err)
	}
	list, more, err := panel.Store.listSiteDiagnosisHistory(ctx, first, 0)
	if err != nil || more || len(list) != 1 || list[0].ID != ids[0] {
		t.Fatalf("unexpected original site archive: %+v %v", list, err)
	}
	full, digest, err := panel.Store.readSiteDiagnosisHistory(ctx, ids[0])
	if err != nil || string(full.Report) != string(origin) || digest != Hash(string(origin)) {
		t.Fatalf("original report changed: %s %v", full.Report, err)
	}
	if err := panel.Store.deleteSiteDiagnosisHistory(ctx, identity{ID: ID()}, ids[0], digest); err == nil {
		t.Fatal("unauthorized removal accepted")
	}
	if err := panel.Store.deleteSiteDiagnosisHistory(ctx, owner, ids[0], strings.Repeat("0", 64)); err == nil {
		t.Fatal("stale deletion accepted")
	}
	if err := panel.Store.deleteSiteDiagnosisHistory(ctx, owner, next[0], digest); err == nil {
		t.Fatal("different report incorrectly deleted")
	}
	if err := panel.Store.deleteSiteDiagnosisHistory(ctx, owner, ids[0], digest); err != nil {
		t.Fatal(err)
	}
	if _, _, err := panel.Store.readSiteDiagnosisHistory(ctx, ids[0]); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted report still present", err)
	}
	if _, err := panel.Store.DB.Exec(`UPDATE app_site_diagnosis_history SET body='{}' WHERE id=?`, next[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := panel.Store.readSiteDiagnosisHistory(ctx, next[0]); err == nil {
		t.Fatal("damaged body was returned as verified")
	}
}

func TestSiteDiagnosisHistoryOrdersSameSecondBySaveOrder(t *testing.T) {
	panel, _ := platformTransactionFixture(t)
	ctx := context.Background()
	siteID := ID()
	const firstID = "ffffffffffffffffffffffffffffffff"
	const lastID = "00000000000000000000000000000001"
	for _, report := range []struct {
		id     string
		domain string
		path   string
	}{
		{firstID, "former.example.test", "/original/"},
		{lastID, "current.example.test", "/latest/"},
	} {
		document, err := json.Marshal(map[string]any{
			"site_id": siteID, "domain": report.domain, "path": report.path,
			"checked_at": "2026-12-03T00:00:00Z",
			"checks":     map[string]any{"http": map[string]any{"status": 200}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = panel.Store.DB.ExecContext(ctx, "INSERT INTO app_site_diagnosis_history "+
			"(id,site_id,domain,probe_path,checked_at,body,digest) VALUES(?,?,?,?,?,?,?)",
			report.id, siteID, report.domain, report.path, "2026-12-03T00:00:00Z", string(document), Hash(string(document)))
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, filter := range []string{"", siteID} {
		list, more, err := panel.Store.listSiteDiagnosisHistory(ctx, filter, 0)
		if err != nil || more || len(list) != 2 || list[0].ID != lastID || list[1].ID != firstID {
			t.Fatalf("same-second reports did not follow save order: %+v, more=%t, err=%v", list, more, err)
		}
	}
	sites, err := panel.Store.siteDiagnosisHistorySites(ctx)
	if err != nil || len(sites) != 1 || sites[0].ID != siteID || sites[0].Domain != "current.example.test" || sites[0].CheckedAt != "2026-12-03T00:00:00Z" {
		t.Fatalf("history filter did not use the latest saved name: %+v, err=%v", sites, err)
	}
}
