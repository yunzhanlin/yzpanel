package core

import (
	"context"
	"errors"
)

// This is a read projection, not a new authoritative state or a copy of logs.
// The insertion identity, rather than the original due time or wall clock,
// orders committed attempts (including overdue runs and overlap skips).
type ScheduleLatestRun struct {
	ID           string `json:"id"`
	ScheduleID   string `json:"schedule_id"`
	ScheduleName string `json:"schedule_name"`
	Trigger      string `json:"trigger"`
	State        string `json:"state"`
	ScheduledFor int64  `json:"scheduled_for"`
	StartedAt    int64  `json:"started_at,omitempty"`
	FinishedAt   int64  `json:"finished_at,omitempty"`
	CreatedAt    string `json:"created_at"`
}

// One materialized pass over historical run identities, not one history scan
// per schedule. Both reads share one SQLite snapshot. No schema/index/history
// rewrite, recent-window limit or executor access is involved.
func (s *Store) SchedulesWithLatest(ctx context.Context) ([]Schedule, map[string]*ScheduleLatestRun, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, scheduleSelect+` WHERE s.deleted_at=0 ORDER BY s.created_at DESC,s.rowid DESC`)
	if err != nil {
		return nil, nil, err
	}
	items := []Schedule{}
	latest := map[string]*ScheduleLatestRun{}
	for rows.Next() {
		v, e := scanSchedule(rows)
		if e != nil {
			rows.Close()
			return nil, nil, e
		}
		items = append(items, v)
		latest[v.ID] = nil
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return nil, nil, err
	}
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if len(items) == 0 {
		if err = tx.Commit(); err != nil {
			return nil, nil, err
		}
		return items, latest, nil
	}
	rows, err = tx.QueryContext(ctx, `SELECT r.id,r.schedule_id,r.schedule_name,r.trigger,r.state,r.scheduled_for,r.started_at,r.finished_at,r.created_at
FROM schedule_runs r JOIN (SELECT schedule_id,MAX(rowid) AS last_row FROM schedule_runs GROUP BY schedule_id) newest ON newest.last_row=r.rowid
JOIN schedules s ON s.id=r.schedule_id WHERE s.deleted_at=0`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		v := new(ScheduleLatestRun)
		if err = rows.Scan(&v.ID, &v.ScheduleID, &v.ScheduleName, &v.Trigger, &v.State, &v.ScheduledFor, &v.StartedAt, &v.FinishedAt, &v.CreatedAt); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if _, ok := latest[v.ScheduleID]; ok {
			latest[v.ScheduleID] = v
		}
	}
	err = rows.Err()
	closeErr = rows.Close()
	if err != nil {
		return nil, nil, err
	}
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, err
	}
	return items, latest, nil
}

type ScheduleRunPage struct {
	Runs       []ScheduleRun `json:"runs"`
	NextBefore string        `json:"next_before,omitempty"`
	Order      string        `json:"order"`
}

func (s *Store) ScheduleRunsFor(ctx context.Context, id string, limit int, before string) (*ScheduleRunPage, error) {
	if !ValidID(id) || limit < 1 || limit > 500 || (before != "" && !ValidID(before)) {
		return nil, errors.New("invalid schedule history request")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRowContext(ctx, `SELECT 1 FROM schedules WHERE id=? AND deleted_at=0`, id).Scan(&exists); err != nil {
		return nil, err
	}
	query := scheduleRunSelect + ` WHERE schedule_id=?`
	args := []any{id}
	if before != "" {
		var row int64
		if err = tx.QueryRowContext(ctx, `SELECT rowid FROM schedule_runs WHERE id=? AND schedule_id=?`, before, id).Scan(&row); err != nil {
			return nil, err
		}
		query += ` AND rowid<?`
		args = append(args, row)
	}
	rows, err := tx.QueryContext(ctx, query+` ORDER BY rowid DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return nil, err
	}
	out := []ScheduleRun{}
	for rows.Next() {
		v, e := scanScheduleRun(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		out = append(out, v)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	result := &ScheduleRunPage{Runs: out, Order: "submission_desc"}
	if len(out) > limit {
		result.Runs = out[:limit]
		result.NextBefore = result.Runs[limit-1].ID
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}
