package core

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type MySQLStorageSnapshot struct {
	ServerID           string `json:"server_id"`
	ReleaseID          string `json:"release_id"`
	DataDirectory      string `json:"data_directory"`
	Filesystem         string `json:"filesystem"`
	MountPoint         string `json:"mount_point"`
	PhysicalMountPoint string `json:"physical_mount_point,omitempty"`
	ReadOnly           bool   `json:"read_only"`
	TotalBytes         string `json:"total_bytes"`
	AvailableBytes     string `json:"available_bytes"`
	SampledAt          string `json:"sampled_at"`
}

var mysqlStorageFilesystem = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (out MySQLStorageSnapshot) ValidFor(server DatabaseServer) bool {
	if out.ServerID != server.ID || out.ReleaseID != server.ReleaseID ||
		out.DataDirectory != "/srv/panel/mysql/"+server.ID+"/data" || !ValidSystemDirectory(out.MountPoint) ||
		!strings.HasPrefix(out.DataDirectory+"/", strings.TrimSuffix(out.MountPoint, "/")+"/") ||
		!mysqlStorageFilesystem.MatchString(out.Filesystem) ||
		out.PhysicalMountPoint != "" && (!ValidMySQLMigrationMount(out.PhysicalMountPoint) ||
			out.MountPoint != out.DataDirectory || out.Filesystem != "ext4" && out.Filesystem != "xfs") {
		return false
	}
	total, totalErr := strconv.ParseUint(out.TotalBytes, 10, 64)
	free, freeErr := strconv.ParseUint(out.AvailableBytes, 10, 64)
	_, dateErr := time.Parse(time.RFC3339, out.SampledAt)
	return totalErr == nil && freeErr == nil && dateErr == nil && total > 0 && free <= total &&
		strconv.FormatUint(total, 10) == out.TotalBytes && strconv.FormatUint(free, 10) == out.AvailableBytes
}

func (a *Server) mysqlStorage(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 存储信息仅完整主机管理员可查看")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	var snapshot MySQLStorageSnapshot
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/databases/instances/"+id+"/storage", nil, &snapshot) != nil ||
		!snapshot.ValidFor(server) {
		fail(w, http.StatusConflict, "暂时无法核对 MySQL 数据目录所在的本地文件系统")
		return
	}
	latest, err := a.Store.DatabaseServer(id)
	if err != nil || latest != server {
		fail(w, http.StatusConflict, "MySQL 实例已变化，请刷新后重试")
		return
	}
	currentAccess, err := a.Store.UserAccess(u.ID)
	if err != nil || currentAccess.Revision != access.Revision {
		fail(w, http.StatusForbidden, "存储信息查看权限已变化")
		return
	}
	send(w, http.StatusOK, snapshot)
}
