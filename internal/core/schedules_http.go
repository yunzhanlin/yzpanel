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
	m.HandleFunc("GET /api/schedules/runs/detail/{run}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		run, e := a.Store.ScheduleRun(r.PathValue("run"))
		if e != nil {
			fail(w, 404, "原运行记录不存在或不可读取")
			return
		}
		send(w, 200, run)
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
