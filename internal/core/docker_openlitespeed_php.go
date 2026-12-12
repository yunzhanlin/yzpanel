package core

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type OpenLiteSpeedPHPInfo struct {
	ProjectID  string   `json:"project_id"`
	ObservedAt string   `json:"observed_at"`
	Version    string   `json:"version"`
	Extensions []string `json:"extensions"`
}

var openLiteSpeedPHP83Version = regexp.MustCompile(`^8\.3\.[0-9]{1,3}$`)
var openLiteSpeedPHPExtension = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_. +()-]{0,79}$`)

func ValidOpenLiteSpeedPHPInfo(info OpenLiteSpeedPHPInfo) bool {
	_, err := time.Parse(time.RFC3339Nano, info.ObservedAt)
	if !ValidID(info.ProjectID) || err != nil || !openLiteSpeedPHP83Version.MatchString(info.Version) || len(info.Extensions) == 0 || len(info.Extensions) > 128 {
		return false
	}
	seen := make(map[string]bool, len(info.Extensions))
	for _, extension := range info.Extensions {
		key := strings.ToLower(extension)
		if !openLiteSpeedPHPExtension.MatchString(extension) || extension != strings.TrimSpace(extension) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func (a *Server) openLiteSpeedPHPInfo(w http.ResponseWriter, r *http.Request, _ identity) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目标识或查询参数无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var report OpenLiteSpeedPHPInfo
	if err := a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+id+"/openlitespeed-php", nil, &report); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if report.ProjectID != id || !ValidOpenLiteSpeedPHPInfo(report) {
		fail(w, http.StatusBadGateway, "OpenLiteSpeed PHP 清单身份或内容无法核对")
		return
	}
	send(w, http.StatusOK, report)
}
