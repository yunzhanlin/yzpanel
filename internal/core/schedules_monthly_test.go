package core

import (
	"testing"
	"time"
)

func monthlyScheduleFixture() Schedule {
	return Schedule{Name: "monthly", Kind: "admin_script", TargetID: "00000000000000000000000000000000", Script: "echo monthly", TimeoutSeconds: 10, ScheduleType: "monthly", Timezone: "UTC", DayOfMonth: 1, RetentionCount: 1, Enabled: true}
}

func TestMonthlyScheduleCalendarAndDST(t *testing.T) {
	for _, tc := range []struct {
		name, zone, after, want string
		day, hour, minute       int
	}{
		{"first", "UTC", "2026-10-25T10:00:00Z", "2026-11-01T00:00:00Z", 1, 0, 0},
		{"no-feb31", "UTC", "2026-01-31T04:15:00Z", "2026-03-31T04:15:00Z", 31, 4, 15},
		{"year-boundary", "UTC", "2026-12-31T04:15:00.000000001Z", "2027-01-31T04:15:00Z", 31, 4, 15},
		{"leap-feb29", "UTC", "2028-01-30T00:00:00Z", "2028-02-29T04:15:00Z", 29, 4, 15},
		{"nonleap-feb29", "UTC", "2027-01-30T00:00:00Z", "2027-03-29T04:15:00Z", 29, 4, 15},
		{"no-april31", "UTC", "2026-04-01T00:00:00Z", "2026-05-31T04:15:00Z", 31, 4, 15},
		{"local-month", "Asia/Shanghai", "2026-10-31T16:00:00Z", "2026-10-31T20:15:00Z", 1, 4, 15},
		{"spring-gap", "America/New_York", "2026-03-01T00:00:00Z", "2026-03-08T07:00:00Z", 8, 2, 30},
		{"fall-first", "America/New_York", "2026-10-31T00:00:00Z", "2026-11-01T05:30:00Z", 1, 1, 30},
		{"fall-no-second", "America/New_York", "2026-11-01T05:30:00Z", "2026-12-01T06:30:00Z", 1, 1, 30},
		{"fall-between-instants", "America/New_York", "2026-11-01T06:00:00Z", "2026-12-01T06:30:00Z", 1, 1, 30},
		{"half-hour-gap", "Australia/Lord_Howe", "2026-10-01T00:00:00Z", "2026-10-03T15:30:00Z", 4, 2, 15},
		{"absent-civil-date", "Pacific/Apia", "2011-12-01T00:00:00Z", "2012-01-29T22:15:00Z", 30, 12, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := monthlyScheduleFixture()
			v.Timezone, v.DayOfMonth, v.Hour, v.Minute = tc.zone, tc.day, tc.hour, tc.minute
			after, err := time.Parse(time.RFC3339Nano, tc.after)
			if err != nil {
				t.Fatal(err)
			}
			next, err := nextScheduleTime(v, after)
			if err != nil || next.Format(time.RFC3339) != tc.want {
				t.Fatal("wrong actual calendar instant", next, tc.want, err)
			}
			if !next.After(after) {
				t.Fatal("non-increasing schedule")
			}
		})
	}
}

func TestMonthlyScheduleValidationAndCRUD(t *testing.T) {
	for _, day := range []int{-1, 0, 32} {
		v := monthlyScheduleFixture()
		v.DayOfMonth = day
		if err := validSchedule(v); err == nil {
			t.Fatal("invalid monthly day accepted", day)
		}
	}
	s := testStore(t)
	base := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	v := monthlyScheduleFixture()
	v.DayOfMonth, v.Hour, v.Minute = 31, 4, 15
	created, err := s.CreateSchedule(v, "owner", base)
	if err != nil || created.DayOfMonth != 31 || created.ScheduleType != "monthly" || time.Unix(created.NextRunAt, 0).UTC().Format(time.RFC3339) != "2026-10-31T04:15:00Z" {
		t.Fatal("monthly create/read", created, err)
	}
	created.DayOfMonth = 28
	updated, err := s.UpdateSchedule(created.ID, created, "owner", base)
	if err != nil || updated.DayOfMonth != 28 || updated.Revision != created.Revision+1 {
		t.Fatal("monthly update", updated, err)
	}
	if _, err = s.UpdateSchedule(created.ID, created, "owner", base); err == nil {
		t.Fatal("stale monthly revision accepted")
	}
	updated.ScheduleType = "daily"
	if _, err = s.UpdateSchedule(updated.ID, updated, "owner", base); err == nil {
		t.Fatal("unrelated monthly day silently accepted for daily task")
	}
	updated.DayOfMonth = 0
	reverted, err := s.UpdateSchedule(updated.ID, updated, "owner", base)
	if err != nil || reverted.ScheduleType != "daily" || reverted.DayOfMonth != 0 {
		t.Fatal("monthly to daily", reverted, err)
	}
	if _, err = s.DB.Exec("UPDATE schedules SET day_of_month=31 WHERE id=?", reverted.ID); err == nil {
		t.Fatal("SQL constraint permits stale monthly day on daily task")
	}
}

func TestMonthlyScheduleDueAdvancesAcrossAbsentMonthsOnce(t *testing.T) {
	s := testStore(t)
	v := monthlyScheduleFixture()
	v.DayOfMonth, v.Hour = 31, 4
	created, err := s.CreateSchedule(v, "owner", time.Date(2026, 1, 30, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC)
	for range 2 {
		if err = s.enqueueDueSchedules(now); err != nil {
			t.Fatal(err)
		}
	}
	current, err := s.Schedule(created.ID)
	if err != nil || time.Unix(current.NextRunAt, 0).UTC().Format(time.RFC3339) != "2026-03-31T04:00:00Z" {
		t.Fatal("monthly due failed to skip February", current, err)
	}
	runs, err := s.ScheduleRuns(10)
	if err != nil || len(runs) != 1 || runs[0].Trigger != "scheduled" || runs[0].State != "queued" || runs[0].ScheduledFor != created.NextRunAt {
		t.Fatal("duplicate or changed due identity", runs, err)
	}
	if err = s.enqueueDueSchedules(time.Date(2026, 3, 31, 4, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	runs, err = s.ScheduleRuns(10)
	if err != nil || len(runs) != 2 || runs[0].State != "skipped" {
		t.Fatal("monthly overlap was not recorded", runs, err)
	}
	current, err = s.Schedule(created.ID)
	if err != nil || time.Unix(current.NextRunAt, 0).UTC().Format(time.RFC3339) != "2026-05-31T04:00:00Z" {
		t.Fatal("overlap must still advance past missing April31", current, err)
	}
}
