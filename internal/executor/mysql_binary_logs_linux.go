//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const mysqlBinaryLogStatusSQL = `SELECT JSON_OBJECT(
  'version',@@version,'port',@@port,'data_dir',@@datadir,'socket',@@socket,'server_uuid',@@server_uuid,
  'enabled',CAST(@@GLOBAL.log_bin AS UNSIGNED),'expiry_seconds',@@GLOBAL.binlog_expire_logs_seconds,
  'automatic_expiry',CAST(@@GLOBAL.binlog_expire_logs_auto_purge AS UNSIGNED));
`

type mysqlBinaryLogStatus struct {
	Version    string  `json:"version"`
	Port       int     `json:"port"`
	DataDir    string  `json:"data_dir"`
	Socket     string  `json:"socket"`
	ServerUUID string  `json:"server_uuid"`
	Enabled    *uint8  `json:"enabled"`
	Expiry     *uint32 `json:"expiry_seconds"`
	AutoExpiry *uint8  `json:"automatic_expiry"`
}

func parseMySQLBinaryLogStatus(server core.DatabaseServer, raw string) (mysqlBinaryLogStatus, error) {
	var info mysqlBinaryLogStatus
	release, ok := runtimecatalog.Find(server.ReleaseID)
	if !ok || release.Family != "mysql" || json.Unmarshal([]byte(raw), &info) != nil ||
		info.Version != runtimecatalog.MySQLReportedVersion(release.Version) ||
		info.Port != server.Port || info.DataDir != mysqlDir(server.ID)+"/data/" || info.Socket != mysqlSocket(server.ID) ||
		!core.ValidID(strings.ReplaceAll(info.ServerUUID, "-", "")) ||
		info.Enabled == nil || *info.Enabled > 1 || info.Expiry == nil || info.AutoExpiry == nil || *info.AutoExpiry > 1 {
		return info, errors.New("MySQL 实例二进制日志状态无法确认")
	}
	return info, nil
}

func listMySQLBinaryLogInventory(server core.DatabaseServer, info mysqlBinaryLogStatus, raw string) (core.MySQLBinaryLogs, error) {
	out := core.MySQLBinaryLogs{
		ServerID: server.ID, ReleaseID: server.ReleaseID, ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Enabled: *info.Enabled == 1, ExpirySeconds: *info.Expiry, AutomaticExpiry: *info.AutoExpiry == 1,
		Files: []core.MySQLBinaryLog{},
	}
	recent := [core.MySQLBinaryLogDisplayLimit]core.MySQLBinaryLog{}
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		if line == "" && raw == "" {
			break
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 || fields[2] != "Yes" && fields[2] != "No" {
			return out, errors.New("MySQL 二进制日志清单格式异常")
		}
		size, err := strconv.ParseUint(fields[1], 10, 53)
		file := core.MySQLBinaryLog{Name: fields[0], Bytes: size, Encrypted: fields[2] == "Yes"}
		if err != nil || !file.Valid() || size > (1<<53-1)-out.TotalBytes {
			return out, errors.New("MySQL 二进制日志大小无效")
		}
		recent[out.TotalLogs%len(recent)] = file
		out.TotalBytes += size
		out.TotalLogs++
	}
	for idx := out.TotalLogs; idx > max(0, out.TotalLogs-len(recent)); idx-- {
		out.Files = append(out.Files, recent[(idx-1)%len(recent)])
	}
	if !out.Valid(server) {
		return out, errors.New("MySQL 二进制日志清单无法确认")
	}
	return out, nil
}

func mysqlBinaryLogRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/databases/instances/{id}/binary-logs", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusNotFound, map[string]string{"error": "未找到 MySQL 实例"})
			return
		}
		out, err := sampleMySQLBinaryLogs(r.Context(), id)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": "暂时无法核对该实例的二进制日志"})
			return
		}
		respond(w, http.StatusOK, out)
	})
}

func sampleMySQLBinaryLogs(ctx context.Context, id string) (core.MySQLBinaryLogs, error) {
	lock, err := mysqlMaintenanceStateLockAt(mysqlJobs, id+".lock", syscall.LOCK_SH)
	if errors.Is(err, os.ErrNotExist) {
		if err = ensureMySQLMaintenanceManagedDirectoryAt(mysqlJobs); err == nil {
			lock, err = openMySQLStateLockAt(mysqlJobs, id+".lock", syscall.LOCK_SH, true)
		}
	}
	if err != nil {
		return core.MySQLBinaryLogs{}, err
	}
	defer lock.Close()
	manifest, err := readMySQL(id)
	if err != nil || !manifest.Ready {
		return core.MySQLBinaryLogs{}, errors.New("MySQL 实例清单未就绪")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := mysqlQuery(ctx, manifest.Server, mysqlBinaryLogStatusSQL)
	if err != nil {
		return core.MySQLBinaryLogs{}, err
	}
	status, err := parseMySQLBinaryLogStatus(manifest.Server, raw)
	if err != nil {
		return core.MySQLBinaryLogs{}, err
	}
	if *status.Enabled == 0 {
		return listMySQLBinaryLogInventory(manifest.Server, status, "")
	}

	// Reconfirm identity on the connection that provides the log metadata.
	result := &boundedBuffer{max: 2 * 1024 * 1024}
	args := []string{"--batch", "--skip-column-names", "--raw", "--binary-mode", "--default-character-set=utf8mb4"}
	err = mysqlCommand(ctx, manifest.Server, "mysql", args, strings.NewReader(mysqlBinaryLogStatusSQL+"SHOW BINARY LOGS;\n"), result)
	if err != nil || result.truncated {
		return core.MySQLBinaryLogs{}, errors.New("MySQL 二进制日志清单超出核对范围或读取失败")
	}
	line, records, ok := strings.Cut(result.String(), "\n")
	current, err := parseMySQLBinaryLogStatus(manifest.Server, line)
	if !ok || err != nil || current.ServerUUID != status.ServerUUID || *current.Enabled != 1 {
		return core.MySQLBinaryLogs{}, errors.New("MySQL 二进制日志实例在核对中变化")
	}
	return listMySQLBinaryLogInventory(manifest.Server, current, records)
}
