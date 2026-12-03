package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

const scheduleRunContextsDDL = `CREATE TABLE schedule_run_contexts(run_id TEXT PRIMARY KEY REFERENCES schedule_runs(id),format INTEGER NOT NULL CHECK(format=1),schedule_id TEXT NOT NULL REFERENCES schedules(id),kind TEXT NOT NULL,target_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),actor TEXT NOT NULL,request_key TEXT UNIQUE,payload TEXT NOT NULL CHECK(length(payload)<=32768),payload_sha256 TEXT NOT NULL)`

// Old runs retain context_format=0. No configuration is inferred or backfilled
// for historical rows; every new queued or skipped run saves its own context.
// Active old runs must finish under their original release before migration.
func MigrateScheduleRunContexts(db *sql.DB, at string) error {
	if _, e := time.Parse(time.RFC3339, at); e != nil {
		return e
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var prior, applied int
	if e = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=66`).Scan(&prior); e != nil || prior != 1 {
		return errors.New("计划运行迁移缺少原66结构")
	}
	if e = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=67`).Scan(&applied); e != nil {
		return e
	}
	rows, e := tx.Query(`PRAGMA table_info(schedule_runs)`)
	if e != nil {
		return e
	}
	names := []string{}
	for rows.Next() {
		var cid, nn, pk int
		var name, typ string
		var def any
		if e = rows.Scan(&cid, &name, &typ, &nn, &def, &pk); e != nil {
			rows.Close()
			return e
		}
		names = append(names, name)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	want := []string{"id", "schedule_id", "schedule_name", "trigger", "state", "scheduled_for", "started_at", "finished_at", "job_id", "artifact_id", "error", "log", "created_at"}
	if applied == 1 {
		want = append(want, "context_format")
	}
	if marshalString(names) != marshalString(want) {
		return errors.New("计划运行原结构变化，未迁移或回填")
	}
	activeQuery := `SELECT count(*) FROM schedule_runs WHERE state IN ('queued','running')`
	if applied == 1 {
		activeQuery += ` AND context_format=0`
	}
	var legacyActive int
	if e = tx.QueryRow(activeQuery).Scan(&legacyActive); e != nil {
		return e
	}
	if legacyActive != 0 {
		return errLegacyScheduleActive
	}
	if applied == 0 {
		if _, e = tx.Exec(`ALTER TABLE schedule_runs ADD COLUMN context_format INTEGER NOT NULL DEFAULT 0 CHECK(context_format IN (0,1));` + scheduleRunContextsDDL); e != nil {
			return e
		}
		if _, e = tx.Exec(`INSERT INTO schema_migrations VALUES(67,?)`, at); e != nil {
			return e
		}
	}
	var ddl string
	if e = tx.QueryRow(`SELECT sql FROM sqlite_master WHERE name='schedule_run_contexts'`).Scan(&ddl); e != nil || ddl != scheduleRunContextsDDL {
		return errors.New("计划原运行上下文结构不可核对")
	}
	return tx.Commit()
}

type scheduleContextReader interface{ QueryRow(string, ...any) *sql.Row }

func checkedScheduleContext(raw, digest string, run ScheduleRun, scheduleID, kind, target string, revision int64) (Schedule, error) {
	var v Schedule
	if len(raw) > 32768 || Hash(raw) != digest {
		return v, errors.New("原计划运行上下文摘要不一致")
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&v); e != nil {
		return v, errors.New("原计划运行上下文不可读取")
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return v, errors.New("原计划运行上下文包含额外内容")
	}
	if !ValidID(run.ID) || !ValidID(scheduleID) || !ValidID(target) || v.ID != run.ScheduleID || v.ID != scheduleID || v.Name != run.ScheduleName || v.Kind != kind || v.TargetID != target || v.Revision != revision || revision < 1 {
		return v, errors.New("原计划运行身份不一致")
	}
	if e := validSchedule(v); e != nil {
		return v, e
	}
	if e := validScheduleScript(v); e != nil {
		return v, e
	}
	if v.RemoteID != "" && !ValidID(v.RemoteID) {
		return v, errors.New("原远端标识无效")
	}
	if v.ScriptSiteID != "" && v.ReleaseID != "" && (!strings.HasPrefix(v.ReleaseID, "php-") || len(v.ReleaseID) > 80) {
		return v, errors.New("原PHP精确版本缺失")
	}
	return v, nil
}

func saveScheduleRunContext(tx *sql.Tx, run ScheduleRun, v Schedule, actor, key string) error {
	if v.Kind == "log_cleanup" {
		if _, err := tx.Exec(`INSERT INTO schedule_log_operations(run_id,site_id,retention_days,created_at) VALUES(?,?,?,?)`, run.ID, v.TargetID, v.RetentionCount, run.CreatedAt); err != nil {
			return err
		}
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	digest := Hash(string(raw))
	if _, e = checkedScheduleContext(string(raw), digest, run, v.ID, v.Kind, v.TargetID, v.Revision); e != nil {
		return e
	}
	var request any
	if key != "" {
		request = key
	}
	_, e = tx.Exec(`INSERT INTO schedule_run_contexts(run_id,format,schedule_id,kind,target_id,revision,actor,request_key,payload,payload_sha256) VALUES(?,1,?,?,?,?,?,?,?,?)`, run.ID, v.ID, v.Kind, v.TargetID, v.Revision, actor, request, string(raw), digest)
	return e
}

var errLegacyScheduleActive = errors.New("旧计划运行尚未收尾，保留原任务、产物与参数记录；请由原版本核对处理后再升级")

func requireCurrentScheduleRuns(q scheduleContextReader) error {
	var count int
	if e := q.QueryRow(`SELECT count(*) FROM schedule_runs WHERE context_format=0 AND state IN ('queued','running')`).Scan(&count); e != nil {
		return e
	}
	if count != 0 {
		return errLegacyScheduleActive
	}
	return nil
}

func readScheduleRunContext(q scheduleContextReader, run ScheduleRun) (Schedule, error) {
	if run.ContextFormat == 0 {
		var n int
		if e := q.QueryRow(`SELECT count(*) FROM schedule_run_contexts WHERE run_id=?`, run.ID).Scan(&n); e != nil {
			return Schedule{}, e
		}
		if n != 0 {
			return Schedule{}, errors.New("旧计划运行出现未知上下文")
		}
		return Schedule{}, errors.New("旧运行未保留原参数快照，仅可读取历史，未采用当前计划或远端配置")
	}
	if run.ContextFormat != 1 {
		return Schedule{}, errors.New("计划运行上下文格式未知")
	}
	var format int
	var scheduleID, kind, target, raw, digest string
	var revision int64
	e := q.QueryRow(`SELECT format,schedule_id,kind,target_id,revision,payload,payload_sha256 FROM schedule_run_contexts WHERE run_id=?`, run.ID).Scan(&format, &scheduleID, &kind, &target, &revision, &raw, &digest)
	if e != nil || format != 1 {
		return Schedule{}, errors.New("原计划运行上下文缺失或损坏，未使用后来配置")
	}
	return checkedScheduleContext(raw, digest, run, scheduleID, kind, target, revision)
}

func (s *Store) ScheduleRun(id string) (ScheduleRun, error) {
	if !ValidID(id) {
		return ScheduleRun{}, errors.New("运行标识无效")
	}
	return scanScheduleRun(s.DB.QueryRow(scheduleRunSelect+` WHERE id=?`, id))
}

func observeManualScheduleRun(q scheduleContextReader, id, key, actor string, revision int64) (ScheduleRun, bool, error) {
	var runID, owner string
	var expected int64
	e := q.QueryRow(`SELECT run_id,actor,revision FROM schedule_run_contexts WHERE request_key=?`, key).Scan(&runID, &owner, &expected)
	if errors.Is(e, sql.ErrNoRows) {
		return ScheduleRun{}, false, nil
	}
	if e != nil {
		return ScheduleRun{}, true, e
	}
	run, e := scanScheduleRun(q.QueryRow(scheduleRunSelect+` WHERE id=?`, runID))
	if e != nil {
		return run, true, e
	}
	if run.ContextFormat != 1 || run.Trigger != "manual" || run.ScheduleID != id || owner != actor || expected != revision {
		return run, true, errors.New("原请求编号对应不同计划、修订或账号")
	}
	_, e = readScheduleRunContext(q, run)
	return run, true, e
}

func (s *Store) QueueManualScheduleRun(id, key string, revision int64, actor string, at time.Time) (ScheduleRun, error) {
	if !ValidID(id) || revision < 1 || key == "" || len(key) > 128 || strings.TrimSpace(key) != key || actor == "" {
		return ScheduleRun{}, errors.New("请保留原编号并确认计划修订")
	}
	for _, c := range key {
		if c < 33 || c > 126 {
			return ScheduleRun{}, errors.New("原请求编号无效")
		}
	}
	return s.queueScheduleRun(id, "manual", actor, at, key, revision)
}

// The selected kind and every execution parameter come from the original
// context for new runs. Old format0 is retained as readonly history only.
func (s *Store) nextDirectScheduleRun(kind string, now time.Time) (ScheduleRun, Schedule, int, error) {
	if e := requireCurrentScheduleRuns(s.DB); e != nil {
		return ScheduleRun{}, Schedule{}, 0, e
	}
	var id string
	var attempts int
	e := s.DB.QueryRow(`SELECT r.id,d.attempts FROM schedule_runs r JOIN schedules s ON s.id=r.schedule_id JOIN schedule_direct_jobs d ON d.run_id=r.id LEFT JOIN schedule_run_contexts c ON c.run_id=r.id WHERE r.state='running' AND d.state='pending' AND d.next_attempt_at<=? AND CASE WHEN r.context_format=1 THEN COALESCE(c.kind,s.kind) ELSE '' END=? ORDER BY r.started_at,r.rowid LIMIT 1`, now.Unix(), kind).Scan(&id, &attempts)
	if e != nil {
		return ScheduleRun{}, Schedule{}, 0, e
	}
	run, e := s.ScheduleRun(id)
	if e != nil {
		return run, Schedule{}, attempts, e
	}
	if run.ContextFormat == 0 {
		return run, Schedule{}, attempts, errLegacyScheduleActive
	}
	v, e := readScheduleRunContext(s.DB, run)
	if e != nil {
		_ = s.failScheduleRun(id, e.Error(), now)
		return run, v, attempts, e
	}
	if v.Kind != kind {
		return run, v, attempts, errors.New("原运行类型不可核对")
	}
	return run, v, attempts, nil
}

func (s *Store) queueScheduleRunRemote(runID, kind, artifact string) error {
	run, e := s.ScheduleRun(runID)
	if e != nil {
		return e
	}
	v, e := readScheduleRunContext(s.DB, run)
	if e != nil {
		return e
	}
	if v.RemoteID == "" {
		return nil
	}
	_, e = s.QueueRemoteCopy(v.RemoteID, kind, artifact, "scheduler")
	return e
}
