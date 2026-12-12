package core

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

type MySQLTransportDiagnostics struct {
	Required  *bool      `json:"required,omitempty"`
	Protocols []string   `json:"protocols,omitempty"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
}

type MySQLDiagnostics struct {
	ServerID      string                     `json:"server_id"`
	ReleaseID     string                     `json:"release_id"`
	SampledAt     time.Time                  `json:"sampled_at"`
	SampleState   string                     `json:"sample_state"`
	Settings      map[string]string          `json:"settings"`
	Counters      map[string]string          `json:"counters"`
	Transport     *MySQLTransportDiagnostics `json:"transport,omitempty"`
	LogState      string                     `json:"log_state"`
	ErrorLog      string                     `json:"error_log,omitempty"`
	LogTruncated  bool                       `json:"log_truncated,omitempty"`
	SlowLogState  string                     `json:"slow_log_state,omitempty"`
	SlowLog       string                     `json:"slow_log,omitempty"`
	SlowTruncated bool                       `json:"slow_log_truncated,omitempty"`
}

func (a *Server) mysqlDiagnosticsRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/databases/instances/{id}/configuration", a.authorize(a.mysqlConfiguration))
	m.HandleFunc("GET /api/databases/instances/{id}/storage", a.authorize(a.mysqlStorage))
	m.HandleFunc("GET /api/databases/instances/{id}/storage/migration", a.authorize(a.mysqlStorageMigrationPreview))
	m.HandleFunc("POST /api/databases/instances/{id}/storage/migration", a.authorize(a.moveMySQLStorage))
	m.HandleFunc("GET /api/databases/instances/{id}/memory-protection", a.authorize(a.mysqlMemoryProtection))
	m.HandleFunc("POST /api/databases/instances/{id}/memory-protection", a.authorize(a.mysqlMemoryProtection))
	m.HandleFunc("GET /api/databases/instances/{id}/binary-logs", a.authorize(a.mysqlBinaryLogs))
	m.HandleFunc("GET /api/databases/instances/{id}/tuning", a.authorize(a.mysqlTuning))
	m.HandleFunc("POST /api/databases/instances/{id}/tuning", a.authorize(a.mysqlTuning))
	m.HandleFunc("GET /api/databases/instances/{id}/diagnostics", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		scope := r.URL.RawQuery
		if !ValidID(id) || scope != "" && scope != "scope=metrics" && scope != "scope=error" && scope != "scope=slow" {
			fail(w, 404, "MySQL 实例不存在")
			return
		}
		server, err := a.Store.DatabaseServer(id)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 404, "MySQL 实例不存在")
			return
		}
		if err != nil || a.Executor == nil {
			fail(w, 503, "MySQL 实例诊断暂不可用")
			return
		}
		access, err := a.Store.UserAccess(u.ID)
		if err != nil {
			fail(w, 403, "无法核对诊断权限")
			return
		}
		path := "/v1/databases/instances/" + server.ID + "/diagnostics"
		canReadLogs := fullAdministrator(access) && len(access.SiteIDs) == 0
		withErrorLog := canReadLogs && (scope == "" || scope == "scope=error")
		withSlowLog := canReadLogs && (scope == "" || scope == "scope=slow")
		switch {
		case withErrorLog && withSlowLog:
			path += "?error_log=1"
		case withErrorLog, withSlowLog:
			path += "?" + scope
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		var out MySQLDiagnostics
		if err := a.Executor.Call(ctx, http.MethodGet, path, nil, &out); err != nil || out.ServerID != server.ID || out.ReleaseID != server.ReleaseID {
			fail(w, 503, "MySQL 实例诊断暂不可用")
			return
		}
		current, err := a.Store.UserAccess(u.ID)
		if err != nil || current.Revision != access.Revision {
			fail(w, http.StatusForbidden, "MySQL 实例诊断权限已变化，请刷新")
			return
		}
		if !withErrorLog {
			out.LogState, out.ErrorLog, out.LogTruncated = "restricted", "", false
		}
		if !withSlowLog {
			out.SlowLogState, out.SlowLog, out.SlowTruncated = "restricted", "", false
		}
		send(w, 200, out)
	}))
}
