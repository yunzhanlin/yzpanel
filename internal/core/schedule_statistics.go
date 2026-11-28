package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var errScheduleStatisticsRange = errors.New("计划统计范围无效")

type ScheduleStatisticsQuery struct {
	Period, Timezone, FromDate, ToDate string
}

type ScheduleStatistics struct {
	Period          string `json:"period"`
	Timezone        string `json:"timezone"`
	From            int64  `json:"from"`
	ToExclusive     int64  `json:"to_exclusive"`
	AsOf            int64  `json:"as_of"`
	Total           int64  `json:"total"`
	Succeeded       int64  `json:"succeeded"`
	Failed          int64  `json:"failed"`
	Skipped         int64  `json:"skipped"`
	TodayStarted    int64  `json:"today_started"`
	FailedLast7Days int64  `json:"failed_last_7_days"`
}

// These additive indexes do not change any recorded due/start/finish time.
// Terminal statistics use actual completion, with historical missing fields
// falling back to start/due time. The recent-log page limit is unrelated.
const scheduleStatisticsTime = `COALESCE(NULLIF(finished_at,0),NULLIF(started_at,0),scheduled_for)`
const scheduleStatisticsStates = `state IN ('succeeded','failed','skipped')`

func MigrateScheduleStatistics(db *sql.DB, appliedAt string) error {
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return err
	}
	var applied int
	if err := db.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=61`).Scan(&applied); err != nil {
		return err
	}
	if applied != 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`CREATE INDEX schedule_run_stats_completed ON schedule_runs (` + scheduleStatisticsTime + `) WHERE ` + scheduleStatisticsStates,
		`CREATE INDEX schedule_run_stats_started ON schedule_runs(started_at) WHERE started_at>0`,
	} {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO schema_migrations VALUES(61,?)`, appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}

// Resolve calendar boundaries at second precision without assuming midnight
// is unique or exists. Havana changes at midnight; a skipped calendar date
// resolves to the next boundary and is reported as nonexistent to the picker.
func scheduleCalendarBoundary(date string, loc *time.Location) (time.Time, bool, error) {
	day, err := time.Parse("2006-01-02", date)
	if err != nil || len(date) != 10 || day.Format("2006-01-02") != date || day.Year() < 1970 {
		return time.Time{}, false, errors.New("日期无效")
	}
	low, high := day.Add(-48*time.Hour).Unix(), day.Add(48*time.Hour).Unix()
	for low < high {
		middle := low + (high-low)/2
		if time.Unix(middle, 0).In(loc).Format("2006-01-02") < date {
			low = middle + 1
		} else {
			high = middle
		}
	}
	result := time.Unix(low, 0).In(loc)
	return result, result.Format("2006-01-02") == date, nil
}

func scheduleStatisticsWindow(q ScheduleStatisticsQuery, now time.Time) (ScheduleStatisticsQuery, time.Time, time.Time, *time.Location, error) {
	invalid := func(message string) (ScheduleStatisticsQuery, time.Time, time.Time, *time.Location, error) {
		return q, time.Time{}, time.Time{}, nil, fmt.Errorf("%w：%s", errScheduleStatisticsRange, message)
	}
	if q.Period == "" {
		q.Period = "7"
	}
	if q.Timezone == "" {
		q.Timezone = "UTC"
	}
	if len(q.Timezone) > 64 || now.Unix() <= 0 {
		return invalid("时区或当前时间无效")
	}
	loc, err := time.LoadLocation(q.Timezone)
	if err != nil {
		return invalid("请选择有效时区")
	}
	localNow := now.In(loc)
	calendarToday, _ := time.Parse("2006-01-02", localNow.Format("2006-01-02"))
	if q.Period == "7" || q.Period == "30" {
		if q.FromDate != "" || q.ToDate != "" {
			return invalid("日期只能用于自定义范围")
		}
		days := 7
		if q.Period == "30" {
			days = 30
		}
		start, _, err := scheduleCalendarBoundary(calendarToday.AddDate(0, 0, 1-days).Format("2006-01-02"), loc)
		if err != nil {
			return invalid("当前日期超出统计范围")
		}
		return q, start, now.Add(time.Second), loc, nil
	}
	if q.Period != "custom" {
		return invalid("请选择近7天、近30天或自定义")
	}
	start, exists1, e1 := scheduleCalendarBoundary(q.FromDate, loc)
	last, exists2, e2 := scheduleCalendarBoundary(q.ToDate, loc)
	if e1 != nil || e2 != nil || !exists1 || !exists2 || last.Before(start) {
		return invalid("请输入有效的起止日期")
	}
	if q.ToDate > localNow.Format("2006-01-02") {
		return invalid("结束日期不能晚于今天")
	}
	calendarFirst, _ := time.Parse("2006-01-02", q.FromDate)
	calendarLast, _ := time.Parse("2006-01-02", q.ToDate)
	if calendarLast.AddDate(0, 0, 1).Sub(calendarFirst) > 366*24*time.Hour {
		return invalid("自定义范围最多366天")
	}
	end, _, endErr := scheduleCalendarBoundary(calendarLast.AddDate(0, 0, 1).Format("2006-01-02"), loc)
	if endErr != nil {
		return invalid("结束日期无效")
	}
	if end.After(now.Add(time.Second)) {
		end = now.Add(time.Second)
	}
	return q, start, end, loc, nil
}

func (s *Store) ScheduleRunStatistics(ctx context.Context, q ScheduleStatisticsQuery, now time.Time) (ScheduleStatistics, error) {
	q, start, end, loc, err := scheduleStatisticsWindow(q, now)
	if err != nil {
		return ScheduleStatistics{}, err
	}
	out := ScheduleStatistics{Period: q.Period, Timezone: q.Timezone, From: start.Unix(), ToExclusive: end.Unix(), AsOf: now.Unix()}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	aggregate := func(from, to int64, destination *ScheduleStatistics) error {
		return tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(SUM(state='succeeded'),0),COALESCE(SUM(state='failed'),0),COALESCE(SUM(state='skipped'),0) FROM schedule_runs WHERE `+scheduleStatisticsStates+` AND `+scheduleStatisticsTime+`>0 AND `+scheduleStatisticsTime+`>=? AND `+scheduleStatisticsTime+`<?`, from, to).Scan(&destination.Total, &destination.Succeeded, &destination.Failed, &destination.Skipped)
	}
	if err := aggregate(out.From, out.ToExclusive, &out); err != nil {
		return out, err
	}
	_, sevenStart, _, _, sevenErr := scheduleStatisticsWindow(ScheduleStatisticsQuery{Period: "7", Timezone: q.Timezone}, now)
	if sevenErr != nil {
		return out, sevenErr
	}
	sevenFrom := sevenStart.Unix()
	if out.From == sevenFrom && out.ToExclusive == now.Add(time.Second).Unix() {
		out.FailedLast7Days = out.Failed
	} else {
		var seven ScheduleStatistics
		if err := aggregate(sevenFrom, now.Add(time.Second).Unix(), &seven); err != nil {
			return out, err
		}
		out.FailedLast7Days = seven.Failed
	}
	today, _, todayErr := scheduleCalendarBoundary(now.In(loc).Format("2006-01-02"), loc)
	if todayErr != nil {
		return out, todayErr
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM schedule_runs WHERE started_at>0 AND started_at>=? AND started_at<?`, today.Unix(), now.Add(time.Second).Unix()).Scan(&out.TodayStarted); err != nil {
		return out, err
	}
	return out, tx.Commit()
}
