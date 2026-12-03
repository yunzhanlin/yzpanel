package core

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
)

func TestDailyReportSchedulePreservesReportsAndRejectsStaleEdits(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	revision := int64(0)
	initial, err := readDailyReportSchedule(ctx, s.DB)
	if err != nil || initial != defaultDailyReportSchedule() {
		t.Fatalf("unexpected default schedule: %+v %v", initial, err)
	}
	old := map[string]any{"created_at": "2026-11-11T22:00:00Z", "sites": 4}
	if err := s.saveDailyReportRecord(ctx, "2026-11-11", old); err != nil {
		t.Fatal(err)
	}
	next, err := s.updateDailyReportSchedule(ctx, dailyReportScheduleUpdate{TimeZone: "America/New_York", LocalTime: "08:05", ExpectedRevision: &revision}, "qa")
	if err != nil || next.Revision != 1 {
		t.Fatalf("schedule was not saved: %+v, %v", next, err)
	}
	if _, err = s.updateDailyReportSchedule(ctx, dailyReportScheduleUpdate{TimeZone: "UTC", LocalTime: "09:00", ExpectedRevision: &revision}, "qa"); !errors.Is(err, errDailyReportScheduleChanged) {
		t.Fatalf("stale edit changed the schedule: %v", err)
	}
	if _, err = s.updateDailyReportSchedule(ctx, dailyReportScheduleUpdate{TimeZone: "Local", LocalTime: "08:00", ExpectedRevision: &next.Revision}, "qa"); err == nil {
		t.Fatal("process-local time zone was accepted")
	}
	if _, report, err := readDailyReportRecord(ctx, s.DB, "2026-11-11"); err != nil || report["created_at"] != old["created_at"] {
		t.Fatalf("old report changed after schedule edit: %+v, %v", report, err)
	}
	if err := s.saveDailyReportRecordWithSchedule(ctx, "2026-11-12", old, &revision, true); !errors.Is(err, errDailyReportScheduleChanged) {
		t.Fatalf("report used a schedule which was edited during sampling: %v", err)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='daily-report.schedule'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unexpected schedule audit records: %d, %v", count, err)
	}
}

func TestDailyWorkerRespectsConfiguredLocalTimeAndDeduplicates(t *testing.T) {
	status := dailyWorkerInstalled()
	status.Version = appcatalog.DailyReportScheduleVersion
	a, observations := dailyWorkerFixture(t, status, false)
	ctx := context.Background()
	revision := int64(0)
	if _, err := a.Store.updateDailyReportSchedule(ctx, dailyReportScheduleUpdate{TimeZone: "America/New_York", LocalTime: "08:30", ExpectedRevision: &revision}, "qa"); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 12, 13, 29, 0, 0, time.UTC)
	a.dailyWorkerTick(ctx, at)
	if observations.Load() != 0 || a.dailyWorkerSnapshot(at).State != "waiting_schedule" {
		t.Fatal("report was generated before the local configured time")
	}
	at = at.Add(time.Minute)
	a.dailyWorkerTick(ctx, at)
	a.dailyWorkerTick(ctx, at.Add(time.Minute))
	if observations.Load() != 1 || a.dailyWorkerSnapshot(at.Add(time.Minute)).State != "saved" {
		t.Fatal("scheduled worker did not save once")
	}
	if _, report, err := readDailyReportRecord(ctx, a.Store.DB, "2026-11-12"); err != nil || report["created_at"] != "2026-11-12T13:30:00Z" {
		t.Fatalf("unexpected saved report: %+v, %v", report, err)
	}
	var count int
	if err := a.Store.DB.QueryRow(`SELECT count(*) FROM notifications WHERE source='daily-report'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unexpected notification rows: %d, %v", count, err)
	}
}

func TestDailyReportHeadingSnapshotsKeepOriginalReportsAndOutboundSummary(t *testing.T) {
	status := dailyWorkerInstalled()
	status.Version = appcatalog.DailyReportHeadingVersion
	a, _ := dailyWorkerFixture(t, status, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	previous := `{"created_at":"2026-11-11T13:30:00Z","sites":4}`
	if _, err := a.Store.DB.Exec(`INSERT INTO app_daily_reports VALUES('2026-11-11',?,?)`, previous, Now()); err != nil {
		t.Fatal(err)
	}
	revision := int64(0)
	save := func(heading *string, revision *int64) (dailyReportSchedule, error) {
		return a.Store.updateDailyReportSchedule(ctx, dailyReportScheduleUpdate{
			TimeZone: "UTC", LocalTime: "08:30", Heading: heading, ExpectedRevision: revision,
		}, "qa")
	}
	first := " 云栈运维 & Services "
	schedule, err := save(&first, &revision)
	if err != nil || schedule.Revision != 1 || schedule.Heading != strings.TrimSpace(first) {
		t.Fatalf("initial heading did not persist: %+v, %v", schedule, err)
	}

	manualDay := time.Date(2026, 11, 12, 8, 29, 0, 0, time.UTC)
	if _, err := a.configuredDailyReportNow(ctx, manualDay, true); err != nil {
		t.Fatal(err)
	}
	second := "新名称"
	if _, err := save(&second, &revision); !errors.Is(err, errDailyReportScheduleChanged) {
		t.Fatalf("stale heading update accepted: %v", err)
	}
	for _, invalid := range []string{"抬头\n二行", "抬头\u202e", strings.Repeat("云", 97)} {
		if _, err := save(&invalid, &schedule.Revision); err == nil {
			t.Fatalf("invalid heading accepted: %q", invalid)
		}
	}
	next, err := save(&second, &schedule.Revision)
	if err != nil || next.Revision != 2 || next.Heading != second {
		t.Fatalf("heading revision did not advance: %+v, %v", next, err)
	}
	unchanged, err := save(nil, &next.Revision)
	if err != nil || unchanged != next {
		t.Fatalf("legacy schedule edit dropped heading: %+v, %v", unchanged, err)
	}
	a.dailyWorkerTick(ctx, manualDay.Add(25*time.Hour))
	for day, want := range map[string]string{"2026-11-12": schedule.Heading, "2026-11-13": second} {
		_, record, err := readDailyReportRecord(ctx, a.Store.DB, day)
		if err != nil || record["organization_heading"] != want {
			t.Fatalf("report %s heading differs: %+v, %v", day, record, err)
		}
		summary, err := outboundDailyReportSummary(day, record)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(summary)
		var roundtrip OutboundDailySummary
		if err != nil || json.Unmarshal(encoded, &roundtrip) != nil || roundtrip.OrganizationHeading != want {
			t.Fatalf("outbound summary dropped the snapshot: %s, %v", encoded, err)
		}
	}

	empty := ""
	removed, err := save(&empty, &next.Revision)
	if err != nil || removed.Revision != 3 || removed.Heading != "" {
		t.Fatalf("heading could not be cleared: %+v, %v", removed, err)
	}
	if _, err := a.configuredDailyReportNow(ctx, manualDay.Add(48*time.Hour), true); err != nil {
		t.Fatal(err)
	}
	_, record, err := readDailyReportRecord(ctx, a.Store.DB, "2026-11-14")
	if _, present := record["organization_heading"]; err != nil || present {
		t.Fatalf("cleared heading appears on new report: %+v, %v", record, err)
	}
	var raw string
	if err := a.Store.DB.QueryRow(`SELECT report FROM app_daily_reports WHERE day='2026-11-11'`).Scan(&raw); err != nil || raw != previous {
		t.Fatalf("legacy report changed: %s, %v", raw, err)
	}
}
