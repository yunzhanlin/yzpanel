//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"

	"golang.org/x/sys/unix"
)

const mysqlDiagnosticSQL = `SELECT @@version,@@port,@@datadir,@@socket;
SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','innodb_buffer_pool_size','innodb_redo_log_capacity','table_open_cache','key_buffer_size','innodb_log_buffer_size','thread_stack','slow_query_log','slow_query_log_file','log_output','long_query_time','log_bin','performance_schema','require_secure_transport');
SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected','Threads_running','Max_used_connections','Queries','Slow_queries','Aborted_connects','Connections','Threads_created','Bytes_sent','Bytes_received','Com_commit','Com_rollback','Key_reads','Key_read_requests','Innodb_buffer_pool_reads','Innodb_buffer_pool_read_requests','Created_tmp_tables','Created_tmp_disk_tables','Open_tables','Opened_tables','Select_full_join','Select_scan','Sort_merge_passes','Table_locks_waited','Current_tls_version','Ssl_server_not_before','Ssl_server_not_after');
`

func mysqlDiagnosticsRoutes(m *http.ServeMux) {
	mysqlConfigurationRoutes(m)
	m.HandleFunc("GET /v1/databases/instances/{id}/storage", serveMySQLStorage)
	m.HandleFunc("GET /v1/databases/instances/{id}/storage/migration", serveMySQLStorageMigrationPreview)
	m.HandleFunc("GET /v1/databases/instances/{id}/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		scope := r.URL.RawQuery
		withErrorLog := scope == "error_log=1" || scope == "scope=error"
		withSlowLog := scope == "error_log=1" || scope == "scope=slow"
		if !core.ValidID(id) || scope != "" && !withErrorLog && !withSlowLog {
			respond(w, 404, map[string]string{"error": "MySQL 实例不存在"})
			return
		}
		manifest, err := readMySQL(id)
		if err != nil {
			respond(w, 404, map[string]string{"error": "MySQL 实例清单不可核对"})
			return
		}
		out := core.MySQLDiagnostics{
			ServerID: id, ReleaseID: manifest.Server.ReleaseID, SampledAt: time.Now().UTC(),
			SampleState: "unavailable", Settings: map[string]string{}, Counters: map[string]string{}, LogState: "restricted", SlowLogState: "restricted",
		}
		var slowPath string
		if manifest.Ready {
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			raw, err := mysqlInspectionQuery(ctx, manifest.Server, mysqlDiagnosticSQL)
			cancel()
			switch {
			case errors.Is(err, errMySQLInspectionDeferred):
				out.SampleState = "deferred"
			case err == nil:
				slowPath = parseMySQLDiagnosticSample(manifest.Server, raw, &out)
			}
		}
		if withErrorLog {
			out.LogState = "unavailable"
		}
		if withSlowLog {
			out.SlowLogState = "unavailable"
		}
		if withErrorLog || withSlowLog {
			if identity, err := user.Lookup(mysqlUser(id)); err == nil && identity.Name == "panel-mysql-"+id {
				if uid, err := strconv.ParseUint(identity.Uid, 10, 32); err == nil && uid > 0 {
					if withErrorLog {
						sampleMySQLErrorLog(id, uint32(uid), &out)
					}
					if withSlowLog {
						sampleMySQLSlowLog(id, uint32(uid), slowPath, &out)
					}
				}
			}
		}
		respond(w, 200, out)
	})
}

func sampleMySQLErrorLog(id string, uid uint32, out *core.MySQLDiagnostics) {
	var err error
	out.ErrorLog, out.LogTruncated, err = readMySQLErrorLog(id, uid)
	switch {
	case err == nil:
		out.LogState = "ready"
	case errors.Is(err, os.ErrNotExist):
		out.LogState = "missing"
	}
}

func parseMySQLDiagnosticSample(server core.DatabaseServer, text string, out *core.MySQLDiagnostics) string {
	identity, rest, _ := strings.Cut(text, "\n")
	release, ok := runtimecatalog.Find(server.ReleaseID)
	if !ok || identity != strings.Join([]string{runtimecatalog.MySQLReportedVersion(release.Version), strconv.Itoa(server.Port), mysqlDir(server.ID) + "/data/", mysqlSocket(server.ID)}, "\t") {
		out.SampleState = "identity_mismatch"
		return ""
	}
	var slowPath string
	var transport core.MySQLTransportDiagnostics
	for line := range strings.SplitSeq(rest, "\n") {
		name, value, found := strings.Cut(line, "\t")
		if !found {
			continue
		}
		key := strings.ToLower(name)
		if key == "slow_query_log_file" && len(value) <= 512 {
			slowPath = value
		}
		if len(value) > 24 {
			continue
		}
		switch key {
		case "require_secure_transport":
			if value == "ON" || value == "OFF" {
				required := value == "ON"
				transport.Required = &required
			}
		case "current_tls_version":
			switch value {
			case "TLSv1.2", "TLSv1.3", "TLSv1.2,TLSv1.3", "TLSv1.3,TLSv1.2":
				transport.Protocols = strings.Split(value, ",")
			}
		case "ssl_server_not_before", "ssl_server_not_after":
			if parsed, err := time.Parse("Jan _2 15:04:05 2006 GMT", value); err == nil {
				if key == "ssl_server_not_before" {
					transport.NotBefore = &parsed
				} else {
					transport.NotAfter = &parsed
				}
			}
		case "log_output":
			switch value {
			case "FILE", "TABLE", "FILE,TABLE", "TABLE,FILE", "NONE":
				out.Settings[key] = value
			}
		case "max_connections", "innodb_buffer_pool_size", "innodb_redo_log_capacity", "table_open_cache", "key_buffer_size", "innodb_log_buffer_size", "thread_stack":
			if _, err := strconv.ParseUint(value, 10, 64); err == nil {
				out.Settings[key] = value
			}
		case "slow_query_log", "log_bin", "performance_schema":
			if value == "ON" || value == "OFF" {
				out.Settings[key] = value
			}
		case "long_query_time":
			whole, fraction, decimal := strings.Cut(value, ".")
			_, wholeErr := strconv.ParseUint(whole, 10, 64)
			_, fractionErr := strconv.ParseUint(fraction, 10, 64)
			if wholeErr == nil && (!decimal || fractionErr == nil) {
				out.Settings[key] = value
			}
		case "uptime", "threads_connected", "threads_running", "max_used_connections", "queries", "slow_queries", "aborted_connects", "connections", "threads_created", "bytes_sent", "bytes_received", "com_commit", "com_rollback", "key_reads", "key_read_requests", "innodb_buffer_pool_reads", "innodb_buffer_pool_read_requests", "created_tmp_tables", "created_tmp_disk_tables", "open_tables", "opened_tables", "select_full_join", "select_scan", "sort_merge_passes", "table_locks_waited":
			if _, err := strconv.ParseUint(value, 10, 64); err == nil {
				out.Counters[key] = value
			}
		}
	}
	if len(out.Settings) > 0 && len(out.Counters) > 0 {
		out.SampleState = "ready"
		if transport.Required != nil || len(transport.Protocols) > 0 || transport.NotBefore != nil || transport.NotAfter != nil {
			out.Transport = &transport
		}
	}
	return slowPath
}

func sampleMySQLSlowLog(id string, uid uint32, configured string, out *core.MySQLDiagnostics) {
	if out.SampleState != "ready" {
		return
	}
	if out.Settings["slow_query_log"] == "OFF" {
		out.SlowLogState = "disabled"
		return
	}
	if out.Settings["slow_query_log"] != "ON" {
		return
	}
	if out.Settings["log_output"] == "TABLE" || out.Settings["log_output"] == "NONE" {
		out.SlowLogState = "no_file_output"
		return
	}
	mode := out.Settings["log_output"]
	if mode != "FILE" && mode != "FILE,TABLE" && mode != "TABLE,FILE" {
		return
	}
	directory, name, ok := mysqlSlowLogLocation(id, configured)
	if !ok {
		out.SlowLogState = "outside_instance"
		return
	}
	root, err := openMariaDBCredentialRoot("/srv/panel/mysql")
	if err != nil {
		return
	}
	defer root.Close()
	out.SlowLog, out.SlowTruncated, err = readMySQLDiagnosticLogAt(root, id, directory, name, uid)
	switch {
	case err == nil:
		out.SlowLogState = "ready"
	case errors.Is(err, os.ErrNotExist):
		out.SlowLogState = "missing"
	}
}

func mysqlSlowLogLocation(id, configured string) (string, string, bool) {
	if !core.ValidID(id) || configured == "" || filepath.Clean(configured) != configured {
		return "", "", false
	}
	name := filepath.Base(configured)
	dir := filepath.Dir(configured)
	base := mysqlDir(id)
	if dir == "." && name == configured {
		dir = base + "/data"
	}
	leafOK := len(name) <= 128 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == ""
	if !leafOK || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, "-slow.log") && name != "slow.log" {
		return "", "", false
	}
	switch dir {
	case base + "/data":
		return "data", name, true
	case base + "/logs":
		return "logs", name, true
	}
	return "", "", false
}

func readMySQLErrorLog(id string, uid uint32) (string, bool, error) {
	root, err := openMariaDBCredentialRoot("/srv/panel/mysql")
	if err != nil {
		return "", false, err
	}
	defer root.Close()
	return readMySQLErrorLogAt(root, id, uid)
}

func readMySQLErrorLogAt(root *os.File, id string, uid uint32) (string, bool, error) {
	return readMySQLDiagnosticLogAt(root, id, "logs", "error.log", uid)
}

func readMySQLDiagnosticLogAt(root *os.File, id, directory, name string, uid uint32) (string, bool, error) {
	if !core.ValidID(id) {
		return "", false, errors.New("MySQL 实例标识无效")
	}
	parent := int(root.Fd())
	for _, part := range []string{id, directory} {
		fd, err := unix.Openat(parent, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", false, err
		}
		defer unix.Close(fd)
		var info unix.Stat_t
		if err := unix.Fstat(fd, &info); err != nil || info.Uid != uid || info.Mode&0022 != 0 {
			return "", false, errors.New("MySQL 日志目录归属或权限不可信")
		}
		parent = fd
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uid || info.Mode().Perm()&0022 != 0 || stat.Nlink != 1 {
		return "", false, errors.New("MySQL 日志文件身份不可信")
	}
	const maxBytes = 32 * 1024
	offset := max(0, info.Size()-maxBytes)
	raw := make([]byte, info.Size()-offset)
	n, err := file.ReadAt(raw, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	text := string(raw[:n])
	if offset > 0 {
		_, text, _ = strings.Cut(text, "\n")
	}
	return strings.TrimSpace(text), offset > 0, nil
}
