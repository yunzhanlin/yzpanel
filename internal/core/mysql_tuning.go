package core

import (
	"context"
	"errors"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"time"
)

const MySQLBinlogExpiryMax = 1<<32 - 1

type MySQLTuning struct {
	ServerID            string            `json:"server_id"`
	ReleaseID           string            `json:"release_id"`
	Revision            string            `json:"revision"`
	Values              map[string]uint64 `json:"values"`
	Persisted           map[string]uint64 `json:"persisted"`
	SlowLogFileVerified bool              `json:"slow_log_file_verified"`
}

type MySQLTuningRequest struct {
	RuntimeOnly      bool    `json:"runtime_only,omitempty"`
	ReleaseID        string  `json:"release_id"`
	ExpectedRevision string  `json:"expected_revision"`
	Setting          string  `json:"setting"`
	Value            *uint64 `json:"value"`
}

func validTuningMySQLRelease(id string) bool {
	release, ok := runtimecatalog.Find(id)
	return ok && release.Family == "mysql"
}

func (in MySQLTuningRequest) Valid() bool {
	if !validTuningMySQLRelease(in.ReleaseID) || !validLowerSHA256(in.ExpectedRevision) || in.Value == nil {
		return false
	}
	if in.RuntimeOnly && in.Setting != "long_query_time" && in.Setting != "slow_query_log" {
		return false
	}
	switch in.Setting {
	case "slow_query_log", "require_secure_transport":
		return *in.Value <= 1
	case "long_query_time":
		return *in.Value <= 31536000*1000000
	case "wait_timeout", "interactive_timeout", "net_read_timeout", "net_write_timeout":
		return *in.Value >= 1 && *in.Value <= 31536000
	case "connect_timeout":
		return *in.Value >= 2 && *in.Value <= 31536000
	case "sort_buffer_size":
		return *in.Value >= 32768 && *in.Value <= 16777216 && *in.Value%1024 == 0
	case "read_buffer_size":
		return *in.Value >= 8192 && *in.Value <= 16777216 && *in.Value%1024 == 0
	case "read_rnd_buffer_size":
		return *in.Value >= 1024 && *in.Value <= 16777216 && *in.Value%1024 == 0
	case "join_buffer_size":
		return *in.Value >= 1024 && *in.Value <= 16777216 && *in.Value%1024 == 0
	case "tmp_table_size":
		return *in.Value >= 1024 && *in.Value <= 268435456 && *in.Value%1024 == 0
	case "binlog_cache_size":
		return *in.Value >= 4096 && *in.Value <= 16777216 && *in.Value%4096 == 0
	case "thread_cache_size":
		return *in.Value <= 16384
	case "table_open_cache":
		return *in.Value >= 1 && *in.Value <= 524288
	case "max_connections":
		return *in.Value >= 1 && *in.Value <= 100000
	case "binlog_expire_logs_seconds":
		return *in.Value <= MySQLBinlogExpiryMax
	default:
		return false
	}
}

func (out MySQLTuning) Confirms(server DatabaseServer, in MySQLTuningRequest) bool {
	if !in.Valid() || out.ServerID != server.ID || out.ReleaseID != server.ReleaseID ||
		in.ReleaseID != server.ReleaseID || !validLowerSHA256(out.Revision) {
		return false
	}
	actual, actualOK := out.Values[in.Setting]
	saved, savedOK := out.Persisted[in.Setting]
	if in.RuntimeOnly {
		return actualOK && actual == *in.Value
	}
	return actualOK && savedOK && actual == *in.Value && saved == *in.Value
}

func (a *Server) mysqlTuning(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 性能设置限完整主机管理员")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil || server.Status != "running" || a.Executor == nil {
		fail(w, http.StatusConflict, "请先核对 MySQL 实例运行状态")
		return
	}
	path := "/v1/databases/instances/" + id + "/tuning"
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var out MySQLTuning
	if r.Method == http.MethodGet {
		if err := a.Executor.Call(ctx, http.MethodGet, path, nil, &out); err != nil ||
			out.ServerID != id || out.ReleaseID != server.ReleaseID || !validLowerSHA256(out.Revision) {
			fail(w, http.StatusServiceUnavailable, "无法核对 MySQL 生效和持久化设置")
			return
		}
		current, err := a.Store.UserAccess(u.ID)
		if err != nil || current.Revision != access.Revision {
			fail(w, http.StatusForbidden, "MySQL 设置权限已变化，请刷新")
			return
		}
		send(w, http.StatusOK, out)
		return
	}
	var in MySQLTuningRequest
	if !decode(w, r, &in) {
		return
	}
	if !in.Valid() {
		fail(w, http.StatusBadRequest, "MySQL 性能参数无效")
		return
	}
	if in.ReleaseID != server.ReleaseID {
		fail(w, http.StatusConflict, "MySQL 实例版本已变化，请刷新")
		return
	}
	action := "mysql.tuning." + in.Setting
	if in.RuntimeOnly {
		action += ".runtime"
	}
	if err := a.Store.Audit(u.Username, action+".requested", id, in.ExpectedRevision); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法记录 MySQL 设置操作")
		return
	}
	err = a.Executor.Call(ctx, http.MethodPost, path, in, &out)
	if err != nil || !out.Confirms(server, in) {
		var rejected *ExecutorHTTPError
		if errors.As(err, &rejected) && rejected.Status == http.StatusConflict && rejected.Code == "mysql_tuning_not_started" {
			_ = a.Store.Audit(u.Username, action, id, "not_started")
			fail(w, http.StatusConflict, rejected.Message)
			return
		}
		_ = a.Store.Audit(u.Username, action, id, "unverified")
		fail(w, http.StatusServiceUnavailable, "MySQL 设置结果待核对，请重新读取实例")
		return
	}
	if err := a.Store.Audit(u.Username, action, id, out.Revision); err != nil {
		fail(w, http.StatusServiceUnavailable, "已读回设置，但结果记录写入失败，请刷新")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "MySQL 设置权限已变化，请刷新")
		return
	}

	send(w, http.StatusOK, out)
}
