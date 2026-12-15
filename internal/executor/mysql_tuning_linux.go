//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const mysqlTuningSQL = `SELECT JSON_OBJECT(
 'version',@@version,'port',@@port,'data_dir',@@datadir,'socket',@@socket,'server_uuid',@@server_uuid,
 'persisted_globals_load',CAST(@@persisted_globals_load AS UNSIGNED),
 'slow_query_log',CAST(@@GLOBAL.slow_query_log AS UNSIGNED),'log_output',@@GLOBAL.log_output,
 'slow_query_log_file',@@GLOBAL.slow_query_log_file,
 'long_query_time',CAST(CAST(@@GLOBAL.long_query_time AS DECIMAL(14,6)) AS CHAR),
 'max_connections',@@GLOBAL.max_connections,
 'extra',JSON_OBJECT(
  'sort_buffer_size',@@GLOBAL.sort_buffer_size,
  'read_buffer_size',@@GLOBAL.read_buffer_size,
  'read_rnd_buffer_size',@@GLOBAL.read_rnd_buffer_size,
  'join_buffer_size',@@GLOBAL.join_buffer_size,
  'tmp_table_size',@@GLOBAL.tmp_table_size,
  'binlog_cache_size',@@GLOBAL.binlog_cache_size,

  'wait_timeout',@@GLOBAL.wait_timeout,
  'interactive_timeout',@@GLOBAL.interactive_timeout,
  'connect_timeout',@@GLOBAL.connect_timeout,
  'net_read_timeout',@@GLOBAL.net_read_timeout,
  'net_write_timeout',@@GLOBAL.net_write_timeout,
  'thread_cache_size',@@GLOBAL.thread_cache_size,
  'table_open_cache',@@GLOBAL.table_open_cache),
 'saved_extra',JSON_OBJECT(
  'sort_buffer_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='sort_buffer_size'),
  'read_buffer_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='read_buffer_size'),
  'read_rnd_buffer_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='read_rnd_buffer_size'),
  'join_buffer_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='join_buffer_size'),
  'tmp_table_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='tmp_table_size'),
  'binlog_cache_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='binlog_cache_size'),

  'wait_timeout',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='wait_timeout'),
  'interactive_timeout',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='interactive_timeout'),
  'connect_timeout',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='connect_timeout'),
  'net_read_timeout',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='net_read_timeout'),
  'net_write_timeout',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='net_write_timeout'),
  'thread_cache_size',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='thread_cache_size'),
  'table_open_cache',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='table_open_cache')),
 'secure_transport_required',CAST(@@GLOBAL.require_secure_transport AS UNSIGNED),
 'binlog_enabled',CAST(@@GLOBAL.log_bin AS UNSIGNED),
 'binlog_expire_logs_seconds',@@GLOBAL.binlog_expire_logs_seconds,
 'saved_slow_log',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='slow_query_log'),
 'saved_long_time',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='long_query_time'),
 'saved_max_connections',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='max_connections'),
 'saved_secure_transport',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='require_secure_transport'),
 'saved_binlog_expiry',(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables WHERE VARIABLE_NAME='binlog_expire_logs_seconds')
);
`

type mysqlTuningObservation struct {
	Extra                map[string]uint64  `json:"extra"`
	SavedExtra           map[string]*string `json:"saved_extra"`
	Version              string             `json:"version"`
	Port                 int                `json:"port"`
	DataDir              string             `json:"data_dir"`
	Socket               string             `json:"socket"`
	ServerUUID           string             `json:"server_uuid"`
	PersistedGlobalsLoad int                `json:"persisted_globals_load"`
	SlowLog              *uint64            `json:"slow_query_log"`
	LogOutput            string             `json:"log_output"`
	SlowLogFile          string             `json:"slow_query_log_file"`
	LongTime             string             `json:"long_query_time"`
	MaxConnections       uint64             `json:"max_connections"`
	SavedSlowLog         *string            `json:"saved_slow_log"`
	SavedLongTime        *string            `json:"saved_long_time"`
	SavedMaxConnections  *string            `json:"saved_max_connections"`
	SecureTransport      *uint64            `json:"secure_transport_required"`
	SavedSecureTransport *string            `json:"saved_secure_transport"`
	BinlogEnabled        *uint64            `json:"binlog_enabled"`
	BinlogExpiry         *uint64            `json:"binlog_expire_logs_seconds"`
	SavedBinlogExpiry    *string            `json:"saved_binlog_expiry"`
}

func mysqlTuningDecimalSeconds(raw string) (uint64, error) {
	whole, fraction, decimal := strings.Cut(raw, ".")
	if decimal && (len(fraction) == 0 || len(fraction) > 6) {
		return 0, errors.New("无效的慢查询阈值")
	}
	seconds, err := strconv.ParseUint(whole, 10, 32)
	micros, fractionErr := strconv.ParseUint(fraction+strings.Repeat("0", 6-len(fraction)), 10, 32)
	if err != nil || fractionErr != nil || seconds*1000000+micros > 31536000*1000000 {
		return 0, errors.New("无效的慢查询阈值")
	}
	return seconds*1000000 + micros, nil
}

func parseMySQLTuning(server core.DatabaseServer, raw string) (core.MySQLTuning, mysqlTuningObservation, error) {
	var v mysqlTuningObservation
	release, ok := runtimecatalog.Find(server.ReleaseID)
	if !ok || json.Unmarshal([]byte(raw), &v) != nil || v.Version != runtimecatalog.MySQLReportedVersion(release.Version) ||
		v.Port != server.Port || v.DataDir != mysqlDir(server.ID)+"/data/" || v.Socket != mysqlSocket(server.ID) ||
		!core.ValidID(strings.ReplaceAll(v.ServerUUID, "-", "")) || v.SlowLog == nil || *v.SlowLog > 1 || v.MaxConnections == 0 ||
		v.PersistedGlobalsLoad != 1 {
		return core.MySQLTuning{}, v, errors.New("无法核对实例身份或 MySQL 持久化设置未启用")
	}
	micros, err := mysqlTuningDecimalSeconds(v.LongTime)
	if err != nil {
		return core.MySQLTuning{}, v, err
	}
	out := core.MySQLTuning{
		ServerID: server.ID, ReleaseID: server.ReleaseID, Revision: core.Hash(raw),
		Values:    map[string]uint64{"slow_query_log": *v.SlowLog, "long_query_time": micros, "max_connections": v.MaxConnections},
		Persisted: make(map[string]uint64),
	}
	for _, key := range []string{"sort_buffer_size", "read_buffer_size", "read_rnd_buffer_size", "join_buffer_size", "tmp_table_size", "binlog_cache_size", "wait_timeout", "interactive_timeout", "connect_timeout", "net_read_timeout", "net_write_timeout", "thread_cache_size", "table_open_cache"} {
		val, ok := v.Extra[key]
		if !ok {
			continue
		}
		in := core.MySQLTuningRequest{ReleaseID: server.ReleaseID, ExpectedRevision: out.Revision, Setting: key, Value: &val}
		if !in.Valid() {
			continue
		}
		out.Values[key] = val
		if persisted := v.SavedExtra[key]; persisted != nil {
			if number, err := strconv.ParseUint(*persisted, 10, 64); err == nil {
				out.Persisted[key] = number
			}
		}
	}
	if v.SavedSlowLog != nil {
		switch *v.SavedSlowLog {
		case "ON", "1":
			out.Persisted["slow_query_log"] = 1
		case "OFF", "0":
			out.Persisted["slow_query_log"] = 0
		}
	}
	if v.SavedLongTime != nil {
		if micros, err := mysqlTuningDecimalSeconds(*v.SavedLongTime); err == nil {
			out.Persisted["long_query_time"] = micros
		}
	}
	if v.SavedMaxConnections != nil {
		if max, err := strconv.ParseUint(*v.SavedMaxConnections, 10, 64); err == nil {
			out.Persisted["max_connections"] = max
		}
	}
	if v.SecureTransport != nil && *v.SecureTransport <= 1 {
		out.Values["require_secure_transport"] = *v.SecureTransport
		if v.SavedSecureTransport != nil {
			switch *v.SavedSecureTransport {
			case "ON", "1":
				out.Persisted["require_secure_transport"] = 1
			case "OFF", "0":
				out.Persisted["require_secure_transport"] = 0
			}
		}
	}
	if v.BinlogEnabled != nil && *v.BinlogEnabled == 1 && v.BinlogExpiry != nil && *v.BinlogExpiry <= core.MySQLBinlogExpiryMax {
		out.Values["binlog_expire_logs_seconds"] = *v.BinlogExpiry
		if v.SavedBinlogExpiry != nil {
			if saved, err := strconv.ParseUint(*v.SavedBinlogExpiry, 10, 32); err == nil {
				out.Persisted["binlog_expire_logs_seconds"] = saved
			}
		}
	}
	return out, v, nil
}

func mysqlTuningSlowLogVerified(id string, observation mysqlTuningObservation) bool {
	switch observation.LogOutput {
	case "FILE", "FILE,TABLE", "TABLE,FILE":
	default:
		return false
	}
	directory, name, ok := mysqlSlowLogLocation(id, observation.SlowLogFile)
	if !ok {
		return false
	}
	owner, err := user.Lookup(mysqlUser(id))
	if err != nil || owner.Name != "panel-mysql-"+id {
		return false
	}
	uid, err := strconv.ParseUint(owner.Uid, 10, 32)
	if err != nil || uid == 0 {
		return false
	}
	root, err := openMariaDBCredentialRoot("/srv/panel/mysql")
	if err != nil {
		return false
	}
	defer root.Close()
	_, _, err = readMySQLDiagnosticLogAt(root, id, directory, name, uint32(uid))
	return err == nil || errors.Is(err, os.ErrNotExist)
}

func mysqlTuningStatement(in core.MySQLTuningRequest) string {
	if !in.Valid() {
		return ""
	}
	value := strconv.FormatUint(*in.Value, 10)
	if in.Setting == "long_query_time" {
		value = fmt.Sprintf("%d.%06d", *in.Value/1000000, *in.Value%1000000)
	}
	if in.RuntimeOnly {
		return "SET GLOBAL " + in.Setting + " = " + value + ";\n"
	}
	return "SET PERSIST " + in.Setting + " = " + value + ";\n"
}

func mysqlTuning(m *http.ServeMux) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusNotFound, map[string]string{"error": "MySQL 实例不存在"})
			return
		}
		var in core.MySQLTuningRequest
		changing := r.Method == http.MethodPost
		if changing {
			if !readJSON(w, r, &in) {
				return
			}
			if !in.Valid() {
				respond(w, http.StatusBadRequest, map[string]string{"error": "MySQL 性能参数无效"})
				return
			}
		}
		refuse := func(line string) {
			respond(w, http.StatusConflict, map[string]string{"code": "mysql_tuning_not_started", "error": line})
		}
		lockMode := syscall.LOCK_SH
		if changing {
			lockMode = syscall.LOCK_EX
		}
		lock, err := lockMySQLInstanceAt(mysqlJobs, id, lockMode)
		if err != nil {
			refuse("MySQL 实例正在维护或忙于其他任务")
			return
		}
		defer lock.Close()
		manifest, err := readMySQL(id)
		if err != nil || !manifest.Ready || changing && in.ReleaseID != manifest.Server.ReleaseID {
			refuse("MySQL 实例清单或版本无法核对")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		raw, err := mysqlQuery(ctx, manifest.Server, mysqlTuningSQL)
		if err != nil {
			refuse("无法读取 MySQL 生效和持久化参数")
			return
		}
		before, identity, err := parseMySQLTuning(manifest.Server, raw)
		if err != nil {
			refuse(err.Error())
			return
		}
		before.SlowLogFileVerified = mysqlTuningSlowLogVerified(id, identity)
		if !changing {
			respond(w, http.StatusOK, before)
			return
		}
		if ctx.Err() != nil || before.Revision != in.ExpectedRevision {
			refuse("MySQL 参数已变化，请刷新后重新选择")
			return
		}
		if in.Setting == "slow_query_log" && *in.Value == 1 && !before.SlowLogFileVerified {
			refuse("仅可在已核对当前实例慢日志文件输出时启用")
			return
		}
		if _, supported := before.Values[in.Setting]; !supported {
			refuse("当前实例未启用该设置所需的功能")
			return
		}
		if in.Setting == "require_secure_transport" && *in.Value == 1 {
			raw, err := mysqlQuery(ctx, manifest.Server, mysqlDiagnosticSQL)
			sample := core.MySQLDiagnostics{Settings: map[string]string{}, Counters: map[string]string{}}
			parseMySQLDiagnosticSample(manifest.Server, raw, &sample)
			now := time.Now()
			tls := sample.Transport
			if err != nil || sample.SampleState != "ready" || tls == nil || len(tls.Protocols) == 0 ||
				tls.NotBefore == nil || tls.NotAfter == nil || now.Before(*tls.NotBefore) || !now.Before(*tls.NotAfter) {
				refuse("请先核对当前 TLS 协议和有效的服务端证书")
				return
			}
		}
		afterRaw, applyErr := mysqlQuery(ctx, manifest.Server, mysqlTuningStatement(in)+mysqlTuningSQL)
		after, confirmedIdentity, checkErr := parseMySQLTuning(manifest.Server, afterRaw)
		oldValue, hadValue := before.Persisted[in.Setting]
		newValue, hasValue := after.Persisted[in.Setting]
		if (in.RuntimeOnly && (hadValue != hasValue || oldValue != newValue)) || applyErr != nil || checkErr != nil || confirmedIdentity.ServerUUID != identity.ServerUUID || !after.Confirms(manifest.Server, in) {
			respond(w, http.StatusServiceUnavailable, map[string]string{"error": "MySQL 性能设置结果未确认"})
			return
		}
		after.SlowLogFileVerified = mysqlTuningSlowLogVerified(id, confirmedIdentity)
		respond(w, http.StatusOK, after)
	}
	m.HandleFunc("GET /v1/databases/instances/{id}/tuning", handler)
	m.HandleFunc("POST /v1/databases/instances/{id}/tuning", handler)
}
