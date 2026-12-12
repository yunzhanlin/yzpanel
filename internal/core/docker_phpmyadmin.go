package core

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

const (
	PhpMyAdminLegacyTemplate       = "phpmyadmin"
	PhpMyAdmin523Template          = "phpmyadmin-523"
	PhpMyAdmin523PHP8337Template   = "phpmyadmin-523-php8337"
	PhpMyAdminSocketTarget         = "/run/panel-db"
	phpMyAdmin523AppVersion        = "5.2.3-compat2"
	phpMyAdmin523PHP8337AppVersion = "5.2.3-compat3"
)

func IsPhpMyAdminTemplate(template string) bool {
	return phpMyAdminTemplateImage(template) != ""
}

func phpMyAdminTemplateImage(template string) string {
	switch template {
	case PhpMyAdminLegacyTemplate:
		return dockerPhpMyAdminImage
	case PhpMyAdmin523Template:
		return dockerPhpMyAdmin523Image
	case PhpMyAdmin523PHP8337Template:
		return dockerPhpMyAdmin523PHP8337Image
	}
	return ""
}

func phpMyAdminTemplateAppVersion(template string) string {
	switch template {
	case PhpMyAdmin523Template:
		return phpMyAdmin523AppVersion
	case PhpMyAdmin523PHP8337Template:
		return phpMyAdmin523PHP8337AppVersion
	}
	return ""
}

func PhpMyAdminSocketDirectory(projectID, serverID string) string {
	return "/run/panel-phpmyadmin-db-" + projectID + "-" + serverID
}

// PhpMyAdminCompose retains the original external-server template. Only the
// Linux executor renders the mount for a verified local instance.
func PhpMyAdminCompose(template string, port int, projectID, serverID string) (string, error) {
	image := phpMyAdminTemplateImage(template)
	if image == "" || port < 1024 || port > 65535 || (projectID != "" || serverID != "") && (!ValidID(projectID) || !ValidID(serverID)) {
		return "", errors.New("phpMyAdmin 项目或端口无效")
	}
	environment := "      PMA_ARBITRARY: \"1\"\n"
	mount := ""
	if projectID != "" {
		environment = "      PMA_HOST: localhost\n      PMA_SOCKET: " + PhpMyAdminSocketTarget + "/mysql.sock\n"
		mount = fmt.Sprintf(`    volumes:
      - type: bind
        source: %s
        target: %s
        read_only: true
        bind:
          create_host_path: false
`, PhpMyAdminSocketDirectory(projectID, serverID), PhpMyAdminSocketTarget)
	}
	return fmt.Sprintf(`services:
  phpmyadmin:
    image: %s
    restart: unless-stopped
    environment:
%s      UPLOAD_LIMIT: "256M"
    ports:
      - "127.0.0.1:%d:80"
%s    healthcheck:
      test: ["CMD-SHELL", "php -r '$$s=@fsockopen(\"127.0.0.1\",80); exit($$s?0:1);'"]
      interval: 10s
      timeout: 5s
      retries: 18
      start_period: 30s
`, image, environment, port, mount), nil
}

type PhpMyAdminRuntime struct {
	Version    string   `json:"version"`
	Extensions []string `json:"extensions"`
}

var phpMyAdminRuntimeVersion = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}(?:[-+][A-Za-z0-9.+~-]{1,80})?$`)
var phpMyAdminRuntimeExtension = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_ .+-]{0,49}$`)

func ValidPhpMyAdminRuntime(runtime PhpMyAdminRuntime) bool {
	if !phpMyAdminRuntimeVersion.MatchString(runtime.Version) || len(runtime.Extensions) == 0 || len(runtime.Extensions) > 128 {
		return false
	}
	for i, extension := range runtime.Extensions {
		if !phpMyAdminRuntimeExtension.MatchString(extension) || i > 0 && runtime.Extensions[i-1] >= extension {
			return false
		}
	}
	return true
}

type PhpMyAdminAccessReport struct {
	ProjectID            string                      `json:"project_id"`
	TemplateID           string                      `json:"template_id"`
	Image                string                      `json:"image"`
	ObservedAt           string                      `json:"observed_at"`
	DatabaseMode         string                      `json:"database_mode"`
	DatabaseReachability string                      `json:"database_reachability,omitempty"`
	Listener             ComposeHTTPListenerStatus   `json:"listener"`
	PHP                  *PhpMyAdminRuntime          `json:"php,omitempty"`
	HTTPSCandidates      *[]PhpMyAdminHTTPSCandidate `json:"https_candidates,omitempty"`
}

func MatchesPanelPhpMyAdminImage(template, image string) bool {
	return IsPhpMyAdminTemplate(template) && image == phpMyAdminTemplateImage(template)
}

func (a *Server) dockerPhpMyAdminRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/docker/projects/{id}/phpmyadmin-https/{site}/runtimes", a.authorize(a.phpMyAdminPortalRuntimes))
	m.HandleFunc("POST /api/docker/projects/{id}/phpmyadmin-https/{site}/runtimes", a.authorize(a.movePhpMyAdminPortal))
	m.HandleFunc("POST /api/docker/projects/{id}/phpmyadmin-https", a.authorize(a.createPhpMyAdminHTTPSPortal))
	m.HandleFunc("GET /api/docker/projects/{id}/phpmyadmin-https/{site}", a.authorize(a.verifyPhpMyAdminHTTPS))
	m.HandleFunc("POST /api/docker/projects/{id}/phpmyadmin-https/{site}/policy", a.authorize(a.setPhpMyAdminHTTPSPolicy))
	m.HandleFunc("POST /api/docker/projects/{id}/phpmyadmin-https/{site}/launch", a.authorize(a.launchPhpMyAdminHTTPS))
	m.HandleFunc("GET /api/docker/projects/{id}/phpmyadmin-access", a.authorize(func(w http.ResponseWriter, r *http.Request, user identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "phpMyAdmin 项目标识或查询参数无效")
			return
		}
		var result PhpMyAdminAccessReport
		if err := a.Executor.Call(r.Context(), http.MethodGet, "/v1/docker/projects/"+id+"/phpmyadmin-access", nil, &result); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, result.ObservedAt)
		if result.ProjectID != id || timeErr != nil || !MatchesPanelPhpMyAdminImage(result.TemplateID, result.Image) ||
			!validComposeHTTPListener(result.Listener) || result.Listener.TLS != nil || !validPhpMyAdminDatabaseMode(result.DatabaseMode, result.DatabaseReachability) ||
			result.PHP != nil && !ValidPhpMyAdminRuntime(*result.PHP) {
			fail(w, http.StatusBadGateway, "phpMyAdmin 当前运行检查结果无法核对")
			return
		}
		result.HTTPSCandidates = nil
		if candidates := a.phpMyAdminHTTPSCandidates(id, result.Listener.Port, user, r.Host); candidates != nil {
			result.HTTPSCandidates = &candidates
		}
		send(w, http.StatusOK, result)
	}))
}

// Older executors may omit the reachability observation.
func validPhpMyAdminDatabaseMode(mode, reachability string) bool {
	switch mode {
	case "chosen_at_login":
		return reachability == ""
	case "local_socket":
		return reachability == "" || reachability == "reachable" || reachability == "unavailable"
	default:
		return false
	}
}
