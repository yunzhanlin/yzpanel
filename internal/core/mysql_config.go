package core

import (
	"context"
	"net/http"
	"time"
)

type MySQLConfigSnapshot struct {
	ServerID    string `json:"server_id"`
	ReleaseID   string `json:"release_id"`
	State       string `json:"state"`
	StartupPort int    `json:"startup_port"`
	FilePort    int    `json:"file_port,omitempty"`
	Content     string `json:"content,omitempty"`
}

func (a *Server) mysqlConfiguration(w http.ResponseWriter, r *http.Request, u identity) {
	access, err := a.Store.UserAccess(u.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "MySQL 配置文件仅完整主机管理员可查看")
		return
	}
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	server, err := a.Store.DatabaseServer(id)
	if err != nil {
		fail(w, http.StatusNotFound, "MySQL 实例不存在")
		return
	}
	var snapshot MySQLConfigSnapshot
	path := "/v1/databases/instances/" + id + "/configuration"
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, path, nil, &snapshot) != nil {
		fail(w, http.StatusServiceUnavailable, "暂时无法核对 MySQL 配置文件")
		return
	}
	current, err := a.Store.DatabaseServer(id)
	if err != nil || current != server || snapshot.ServerID != id ||
		snapshot.ReleaseID != current.ReleaseID || snapshot.StartupPort != current.Port {
		fail(w, http.StatusConflict, "MySQL 实例已变化，请刷新后重试")
		return
	}
	if snapshot.State == "ready" {
		if snapshot.Content == "" || len(snapshot.Content) > 16*1024 || !ValidMySQLInstancePort(snapshot.FilePort) {
			fail(w, http.StatusServiceUnavailable, "配置文件回执不完整")
			return
		}
	} else {
		snapshot.FilePort, snapshot.Content = 0, ""
	}
	latest, err := a.Store.UserAccess(u.ID)
	if err != nil || latest.Revision != access.Revision {
		fail(w, http.StatusForbidden, "实例权限已变化，请刷新后重试")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, http.StatusOK, snapshot)
}
