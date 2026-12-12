package core

import (
	"context"
	"net/http"
	"regexp"
	"time"
)

const MySQLBinaryLogDisplayLimit = 200

var mysqlBinaryLogName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.[0-9]{6,10}$`)

type MySQLBinaryLog struct {
	Name      string `json:"name"`
	Bytes     uint64 `json:"bytes"`
	Encrypted bool   `json:"encrypted"`
}

func (file MySQLBinaryLog) Valid() bool {
	return mysqlBinaryLogName.MatchString(file.Name) && file.Bytes > 0
}

type MySQLBinaryLogs struct {
	ServerID        string           `json:"server_id"`
	ReleaseID       string           `json:"release_id"`
	ObservedAt      string           `json:"observed_at"`
	Enabled         bool             `json:"enabled"`
	ExpirySeconds   uint32           `json:"expiry_seconds"`
	AutomaticExpiry bool             `json:"automatic_expiry"`
	TotalLogs       int              `json:"total_logs"`
	TotalBytes      uint64           `json:"total_bytes"`
	Files           []MySQLBinaryLog `json:"files"`
}

func (out MySQLBinaryLogs) Valid(server DatabaseServer) bool {
	if out.ServerID != server.ID || out.ReleaseID != server.ReleaseID || out.Files == nil ||
		len(out.Files) != min(out.TotalLogs, MySQLBinaryLogDisplayLimit) ||
		out.Enabled != (out.TotalLogs > 0) || !out.Enabled && out.TotalBytes != 0 || out.TotalBytes > 1<<53-1 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, out.ObservedAt); err != nil {
		return false
	}
	var displayedBytes uint64
	seen := map[string]bool{}
	for _, file := range out.Files {
		if !file.Valid() || file.Bytes > out.TotalBytes-displayedBytes || seen[file.Name] {
			return false
		}
		displayedBytes += file.Bytes
		seen[file.Name] = true
	}
	return out.TotalLogs > len(out.Files) || out.TotalBytes == displayedBytes
}

func (a *Server) mysqlBinaryLogs(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "二进制日志信息限完整主机管理员")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "未找到 MySQL 实例")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil || server.Status != "running" || a.Executor == nil {
		fail(w, http.StatusConflict, "请先核对该 MySQL 实例的运行状态")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var out MySQLBinaryLogs
	err = a.Executor.Call(ctx, http.MethodGet, "/v1/databases/instances/"+id+"/binary-logs", nil, &out)
	if err != nil || !out.Valid(server) {
		fail(w, http.StatusServiceUnavailable, "暂时无法核对该实例的二进制日志")
		return
	}
	latest, err := a.Store.DatabaseServer(id)
	if err != nil || latest.ReleaseID != server.ReleaseID || latest.Status != "running" || latest.Port != server.Port {
		fail(w, http.StatusConflict, "MySQL 实例状态已变化，请刷新")
		return
	}
	current, err := a.Store.UserAccess(u.ID)
	if err != nil || current.Revision != access.Revision {
		fail(w, http.StatusForbidden, "MySQL 日志查看权限已变化")
		return
	}
	send(w, http.StatusOK, out)
}
