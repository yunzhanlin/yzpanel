//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

type phpMyAdminInspection struct {
	composeHTTPContainer
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		ReadWrite   bool   `json:"RW"`
	} `json:"Mounts"`
}

var phpMyAdminInspectionSlots = make(chan struct{}, 3)
var errPhpMyAdminIdentity = errors.New("无法核对 phpMyAdmin 容器镜像、回环端口或数据库绑定")

func phpMyAdminAccessMode(state phpMyAdminInspection, project composeMetadata) (string, bool) {
	label := state.Config.Labels
	_, timeErr := time.Parse(time.RFC3339Nano, state.State.StartedAt)
	if !core.ValidDockerContainerID(state.ID) || label["com.docker.compose.project"] != project.Engine ||
		label["com.docker.compose.service"] != "phpmyadmin" || !strings.EqualFold(label["com.docker.compose.oneoff"], "false") ||
		!core.MatchesPanelPhpMyAdminImage(project.TemplateID, state.Config.Image) ||
		state.State.Status != "running" || state.State.PID <= 1 || timeErr != nil ||
		project.HostPort < 1024 || project.HostPort > 65535 {
		return "", false
	}
	ports := state.Network.Ports["80/tcp"]
	if len(ports) != 1 || ports[0].HostIP != "127.0.0.1" || ports[0].HostPort != strconv.Itoa(project.HostPort) {
		return "", false
	}
	for endpoint, bindings := range state.Network.Ports {
		if endpoint != "80/tcp" && len(bindings) != 0 {
			return "", false
		}
	}
	env := map[string]string{}
	for _, line := range state.Config.Env {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key != "PMA_ARBITRARY" && key != "PMA_HOST" && key != "PMA_SOCKET" {
			continue
		}
		if _, duplicate := env[key]; duplicate {
			return "", false
		}
		env[key] = value
	}
	mounts := 0
	for _, mount := range state.Mounts {
		if mount.Destination != core.PhpMyAdminSocketTarget {
			continue
		}
		mounts++
		if mount.Type != "bind" || mount.ReadWrite ||
			mount.Source != core.PhpMyAdminSocketDirectory(project.ID, project.MySQLServerID) {
			return "", false
		}
	}
	if project.MySQLServerID == "" && mounts == 0 && env["PMA_HOST"] == "" && env["PMA_SOCKET"] == "" && env["PMA_ARBITRARY"] == "1" {
		return "chosen_at_login", true
	}
	if core.ValidID(project.MySQLServerID) && mounts == 1 && env["PMA_HOST"] == "localhost" &&
		env["PMA_SOCKET"] == core.PhpMyAdminSocketTarget+"/mysql.sock" && (env["PMA_ARBITRARY"] == "" || env["PMA_ARBITRARY"] == "0") {
		return "local_socket", true
	}
	return "", false
}

func inspectPhpMyAdmin(ctx context.Context, project composeMetadata) (phpMyAdminInspection, string, error) {
	var state phpMyAdminInspection
	id, err := composeServiceContainerID(ctx, project, "phpmyadmin")
	if err != nil || id == "" {
		return state, "", errPhpMyAdminIdentity
	}
	raw, err := dockerRequest(ctx, http.MethodGet, "/containers/"+id+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &state) != nil || state.ID != id {
		return phpMyAdminInspection{}, "", errPhpMyAdminIdentity
	}
	mode, ok := phpMyAdminAccessMode(state, project)
	if !ok {
		return phpMyAdminInspection{}, "", errPhpMyAdminIdentity
	}
	return state, mode, nil
}

func withVerifiedPhpMyAdmin(ctx context.Context, id string, observe func(composeMetadata, phpMyAdminInspection, string) error) error {
	if !core.ValidID(id) {
		return errPhpMyAdminIdentity
	}
	select {
	case phpMyAdminInspectionSlots <- struct{}{}:
		defer func() { <-phpMyAdminInspectionSlots }()
	default:
		return errors.New("phpMyAdmin 检查繁忙，请稍后重试")
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return errPhpMyAdminIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	var project composeMetadata
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &project) != nil ||
		project.ID != id || project.Engine != "panel_"+id[:12] || !core.IsPhpMyAdminTemplate(project.TemplateID) || project.Services != 1 {
		return errPhpMyAdminIdentity
	}
	before, mode, err := inspectPhpMyAdmin(ctx, project)
	if err != nil {
		return err
	}
	if err := observe(project, before, mode); err != nil {
		return err
	}
	after, latestMode, err := inspectPhpMyAdmin(ctx, project)
	current, currentInfo, readErr := dir.read("metadata.json", 16<<10)
	if err != nil || readErr != nil || before.ID != after.ID || before.State != after.State || mode != latestMode ||
		!sameComposeUpdateFile(info, currentInfo) || !bytes.Equal(raw, current) {
		return errors.New("检查期间 phpMyAdmin 项目已变化，请重新检查")
	}
	return nil
}

func readPhpMyAdminAccess(ctx context.Context, id string) (core.PhpMyAdminAccessReport, error) {
	var report core.PhpMyAdminAccessReport
	err := withVerifiedPhpMyAdmin(ctx, id, func(project composeMetadata, current phpMyAdminInspection, mode string) error {
		status := probeComposeHTTPListener(ctx, project.HostPort, false)
		runtime := inspectPhpMyAdminPHP(ctx, current.ID)
		var reachability string
		if mode == "local_socket" {
			reachability = phpMyAdminDatabaseReachability(ctx, project.ID, project.MySQLServerID)
		}
		report = core.PhpMyAdminAccessReport{
			ProjectID: id, TemplateID: project.TemplateID, Image: current.Config.Image,
			ObservedAt: core.Now(), DatabaseMode: mode, DatabaseReachability: reachability, Listener: status, PHP: runtime,
		}
		return nil
	})
	return report, err
}

func (s *Service) dockerPhpMyAdminRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/docker/projects/{id}/phpmyadmin-portal-runtimes", s.servePhpMyAdminPortalRuntimes)
	m.HandleFunc("POST /v1/docker/projects/{id}/phpmyadmin-https", s.servePhpMyAdminHTTPS)
	m.HandleFunc("GET /v1/docker/projects/{id}/phpmyadmin-access", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "phpMyAdmin 检查请求不完整"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		report, err := readPhpMyAdminAccess(ctx, id)
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, report)
	})
}
