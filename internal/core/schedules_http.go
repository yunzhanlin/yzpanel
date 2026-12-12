package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"
)

func (a *Server) hydrateScheduleDatabaseTarget(ctx context.Context, v *Schedule) error {
	if v.Kind != "database_backup" || v.DatabaseEngine != "mariadb" {
		if v.Kind == "database_backup" {
			v.DatabaseEngine = "mysql"
		} else {
			v.DatabaseEngine = ""
		}
		v.InstanceID, v.InstanceName, v.ReleaseID = "", "", ""
		return nil
	}
	var databases struct {
		Databases []MariaDBDatabase `json:"databases"`
	}
	if e := a.Executor.Call(ctx, http.MethodGet, "/v1/mariadb/databases", nil, &databases); e != nil {
		return errors.New("无法核对 MariaDB 计划目标")
	}
	var instances struct {
		Instances []MariaDBInstance `json:"instances"`
	}
	if e := a.Executor.Call(ctx, http.MethodGet, "/v1/mariadb/instances", nil, &instances); e != nil {
		return errors.New("无法核对 MariaDB 实例")
	}
	var database *MariaDBDatabase
	for i := range databases.Databases {
		if databases.Databases[i].ID == v.TargetID {
			database = &databases.Databases[i]
			break
		}
	}
	if database == nil {
		return errors.New("MariaDB 计划目标不存在")
	}
	var instance *MariaDBInstance
	for i := range instances.Instances {
		if instances.Instances[i].ID == database.InstanceID {
			instance = &instances.Instances[i]
			break
		}
	}
	if instance == nil || instance.Status != "running" {
		return errors.New("目标 MariaDB 实例未运行")
	}
	v.TargetName, v.InstanceID, v.InstanceName, v.ReleaseID = database.Name, instance.ID, instance.Name, instance.ReleaseID
	return nil
}

func (a *Server) scheduleRoutes(m *http.ServeMux) {
	// Preview uses the exact scheduler calendar, including DST gaps and skipped
	// month days. It takes no script, backup target or credentials.
	m.HandleFunc("POST /api/schedules/preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var cadence struct {
			Type    string `json:"schedule_type"`
			Zone    string `json:"timezone"`
			Hour    int    `json:"hour"`
			Minute  int    `json:"minute"`
			Weekday int    `json:"weekday"`
			Day     int    `json:"day_of_month"`
		}
		if !decode(w, r, &cadence) {
			return
		}
		if cadence.Zone == "" || len(cadence.Zone) > 80 {
			fail(w, 400, "请选择有效时区")
			return
		}
		spec := Schedule{Name: "preview", Kind: "site_backup", TargetID: "00000000000000000000000000000000", RetentionCount: 1, ScheduleType: cadence.Type, Timezone: cadence.Zone, Hour: cadence.Hour, Minute: cadence.Minute, Weekday: cadence.Weekday, DayOfMonth: cadence.Day}
		next, err := nextScheduleTime(spec, time.Now())
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		send(w, 200, map[string]int64{"next": next.Unix()})
	}))
	m.HandleFunc("GET /api/schedules/statistics", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		values := r.URL.Query()
		for key, items := range values {
			if len(items) != 1 || (key != "period" && key != "timezone" && key != "from" && key != "to") {
				fail(w, 400, "计划统计参数无效")
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		out, err := a.Store.ScheduleRunStatistics(ctx, ScheduleStatisticsQuery{Period: values.Get("period"), Timezone: values.Get("timezone"), FromDate: values.Get("from"), ToDate: values.Get("to")}, time.Now())
		if err != nil {
			if errors.Is(err, errScheduleStatisticsRange) {
				fail(w, 400, err.Error())
			} else {
				fail(w, 500, "读取计划任务统计失败")
			}
			return
		}
		send(w, 200, out)
	}))
	a.scheduleRetentionRoutes(m)
	m.HandleFunc("GET /api/schedules/runs/{first}/{second}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		first, second := r.PathValue("first"), r.PathValue("second")
		if first == "detail" {

			run, e := a.Store.ScheduleRun(second)
			if e != nil {
				fail(w, 404, "原运行记录不存在或不可读取")
				return
			}
			send(w, 200, run)
			return
		}
		if second != "log-cleanup" {
			fail(w, 404, "原运行子资源不存在")
			return
		}

		id := first
		if !ValidID(id) {
			fail(w, 400, "日志任务标识无效")
			return
		}
		var site string
		e := a.Store.DB.QueryRowContext(r.Context(), `SELECT site_id FROM schedule_log_operations WHERE run_id=?`, id).Scan(&site)
		if e != nil || !ValidID(site) {
			fail(w, 404, "日志清理任务记录不存在")
			return
		}
		var out LogCleanupInspection
		if a.Executor == nil || a.Executor.Call(r.Context(), http.MethodGet, "/v1/sites/"+site+"/logs/operations/"+id, nil, &out) != nil {
			fail(w, 409, "执行器无法核实日志操作；保留原文件，未执行修改")
			return
		}
		if !ValidLogCleanupInspection(out, id, site) {
			fail(w, 409, errLogCleanupInspection.Error())
			return
		}
		send(w, 200, out)
	}))

	m.HandleFunc("POST /api/schedules/runs/{id}/log-cleanup/continue", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in LogCleanupContinueRequest
		if !decode(w, r, &in) {
			return
		}
		id := r.PathValue("id")
		var site, state string
		e := a.Store.DB.QueryRowContext(r.Context(), `SELECT l.site_id,s.state FROM schedule_log_operations l JOIN schedule_runs s ON s.id=l.run_id WHERE l.run_id=?`, id).Scan(&site, &state)
		if e != nil || !ValidID(id) || in.RequestID != id || in.SiteID != site {
			fail(w, 404, "日志清理任务记录不存在或对象不匹配")
			return
		}
		if state != "failed" {
			fail(w, 409, "仅允许核实已结束且失败的日志任务；不能介入执行、重试或已成功的任务")
			return
		}
		if e = a.Store.Audit(u.Username, "schedule.log_cleanup.continuation_requested", id, "确认原操作未知；请求核实后续条件"); e != nil {
			fail(w, 500, "无法保存核实请求审计；尚未解除阻塞")
			return
		}
		var out LogCleanupContinuation
		if a.Executor == nil || a.Executor.Call(r.Context(), http.MethodPost, "/v1/sites/"+site+"/logs/operations/"+id+"/continue", in, &out) != nil {
			fail(w, 409, "日志、写入进程或原操作无法核实；保留阻塞与全部文件")
			return
		}
		verifiedAt, parseErr := time.Parse(time.RFC3339Nano, out.VerifiedAt)
		if out.RequestID != id || out.SiteID != site || out.PlanSHA256 != in.PlanSHA256 || !validLowerSHA256(out.EvidenceSHA256) || parseErr != nil || verifiedAt.UTC().Format(time.RFC3339Nano) != out.VerifiedAt {
			fail(w, 409, "继续执行核实结果与原操作不匹配")
			return
		}
		if e = a.Store.Audit(u.Username, "schedule.log_cleanup.safe_continuation", id, "原结果仍未知；已核实后续新操作条件"); e != nil {
			fail(w, 503, "执行器已保存核实证据，但面板审计保存失败；可重试本次核实，不会重放日志操作")
			return
		}
		send(w, 200, out)
	}))
	m.HandleFunc("GET /api/schedules", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		items, latest, e := a.Store.SchedulesWithLatest(ctx)
		if e != nil {
			fail(w, 500, "读取计划任务失败")
			return
		}
		send(w, 200, map[string]any{"schedules": items, "latest_runs": latest})
	}))
	m.HandleFunc("GET /api/schedules/{id}/runs", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if !ValidID(r.PathValue("id")) {
			fail(w, 400, "计划标识无效")
			return
		}
		values := r.URL.Query()
		limit := 100
		for key, items := range values {
			if (key != "limit" && key != "before") || len(items) != 1 {
				fail(w, 400, "计划日志参数无效")
				return
			}
		}
		if values.Has("limit") {
			v, e := strconv.Atoi(values.Get("limit"))
			if e != nil || v < 1 || v > 500 {
				fail(w, 400, "计划日志数量应为1–500")
				return
			}
			limit = v
		}
		before := values.Get("before")
		if values.Has("before") && !ValidID(before) {
			fail(w, 400, "计划日志游标无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		page, e := a.Store.ScheduleRunsFor(ctx, r.PathValue("id"), limit, before)
		if errors.Is(e, sql.ErrNoRows) {
			fail(w, 404, "计划或日志游标不存在")
			return
		}
		if e != nil {
			fail(w, 500, "读取该任务执行记录失败")
			return
		}
		send(w, 200, page)
	}))
	m.HandleFunc("POST /api/schedules", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in Schedule
		if !decode(w, r, &in) {
			return
		}
		if e := a.hydrateScheduleDatabaseTarget(r.Context(), &in); e != nil {
			fail(w, 409, e.Error())
			return
		}
		created, e := a.Store.CreateSchedule(in, u.Username, time.Now())
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 201, created)
	}))
	m.HandleFunc("PUT /api/schedules/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in Schedule
		if !decode(w, r, &in) {
			return
		}
		if e := a.hydrateScheduleDatabaseTarget(r.Context(), &in); e != nil {
			fail(w, 409, e.Error())
			return
		}
		updated, e := a.Store.UpdateSchedule(r.PathValue("id"), in, u.Username, time.Now())
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 200, updated)
	}))
	m.HandleFunc("DELETE /api/schedules/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			Revision    int64  `json:"revision"`
			ConfirmName string `json:"confirm_name"`
		}
		if !decode(w, r, &in) {
			return
		}
		if e := a.Store.DeleteSchedule(r.PathValue("id"), in.Revision, in.ConfirmName, u.Username, time.Now()); e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 200, map[string]bool{"ok": true})
	}))
	m.HandleFunc("POST /api/schedules/{id}/run", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			ExpectedRevision int64 `json:"expected_revision"`
		}
		if !decode(w, r, &in) {
			return
		}
		var run ScheduleRun
		var e error
		if key := r.Header.Get("Idempotency-Key"); key != "" {
			run, e = a.Store.QueueManualScheduleRun(r.PathValue("id"), key, in.ExpectedRevision, u.Username, time.Now())
		} else if in.ExpectedRevision != 0 {
			e = errors.New("缺少原执行请求编号，未登记新运行")
		} else {
			run, e = a.Store.QueueScheduleRun(r.PathValue("id"), "manual", u.Username, time.Now())
		}
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, run)
	}))

	m.HandleFunc("GET /api/schedules/runs", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		runs, e := a.Store.ScheduleRuns(limit)
		if e != nil {
			fail(w, 500, "读取计划运行记录失败")
			return
		}
		send(w, 200, map[string]any{"runs": runs, "order": "submission_desc"})
	}))
}
