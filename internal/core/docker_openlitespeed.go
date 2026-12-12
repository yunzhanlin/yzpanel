package core

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	OpenLiteSpeedLegacyTemplate       = "openlitespeed"
	OpenLiteSpeed194Template          = "openlitespeed-194"
	OpenLiteSpeed194PHP8337Template   = "openlitespeed-194-php8337"
	openLiteSpeed194AppVersion        = "1.9.4-compat2"
	openLiteSpeed194PHP8337AppVersion = "1.9.4-compat3"
)

func IsOpenLiteSpeedTemplate(template string) bool {
	return template == OpenLiteSpeedLegacyTemplate || IsOpenLiteSpeed194Template(template)
}

func IsOpenLiteSpeed194Template(template string) bool {
	return template == OpenLiteSpeed194Template || template == OpenLiteSpeed194PHP8337Template
}

func openLiteSpeedTemplateImage(template string) string {
	switch template {
	case OpenLiteSpeedLegacyTemplate:
		return dockerOpenLiteSpeedImage
	case OpenLiteSpeed194Template:
		return dockerOpenLiteSpeed194Image
	case OpenLiteSpeed194PHP8337Template:
		return dockerOpenLiteSpeed194PHP8337Image
	}
	return ""
}

func MatchesPanelOpenLiteSpeedImage(template, image string) bool {
	return IsOpenLiteSpeedTemplate(template) && image == openLiteSpeedTemplateImage(template)
}

type ComposeTLSListenerStatus struct {
	Protocol          string    `json:"protocol"`
	CertificateSHA256 string    `json:"certificate_sha256"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
}

type ComposeHTTPListenerStatus struct {
	Port          int                       `json:"port"`
	HTTPStatus    int                       `json:"http_status"`
	ElapsedMillis int64                     `json:"elapsed_ms"`
	TLS           *ComposeTLSListenerStatus `json:"tls,omitempty"`
}

type OpenLiteSpeedListenerReport struct {
	ProjectID  string                    `json:"project_id"`
	ObservedAt string                    `json:"observed_at"`
	Website    ComposeHTTPListenerStatus `json:"website"`
	WebAdmin   ComposeHTTPListenerStatus `json:"webadmin"`
}

type OpenLiteSpeedConfigReport struct {
	ProjectID  string `json:"project_id"`
	ObservedAt string `json:"observed_at"`
	ExitCode   *int   `json:"exit_code"`
	Errors     int    `json:"errors"`
	Warnings   int    `json:"warnings"`
}

func validComposeHTTPListener(status ComposeHTTPListenerStatus) bool {
	if tls := status.TLS; tls != nil && (status.HTTPStatus == 0 || !validLowerSHA256(tls.CertificateSHA256) ||
		tls.Protocol != "TLS 1.2" && tls.Protocol != "TLS 1.3" || tls.NotBefore.IsZero() || !tls.NotBefore.Before(tls.NotAfter)) {
		return false
	}
	return status.Port >= 1024 && status.Port <= 65535 && status.ElapsedMillis >= 0 &&
		(status.HTTPStatus == 0 || status.HTTPStatus >= 200 && status.HTTPStatus <= 599)
}

func (a *Server) dockerOpenLiteSpeedRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/docker/projects/{id}/openlitespeed-sites", a.authorize(a.openLiteSpeedSites))
	m.HandleFunc("GET /api/docker/projects/{id}/openlitespeed-configuration", a.authorize(a.openLiteSpeedConfiguration))
	m.HandleFunc("GET /api/docker/projects/{id}/openlitespeed-logs/{kind}", a.authorize(a.openLiteSpeedSiteLog))
	m.HandleFunc("POST /api/docker/projects/{id}/openlitespeed-rewrite/{action}", a.authorize(a.openLiteSpeedRewrite))
	m.HandleFunc("GET /api/docker/projects/{id}/openlitespeed-php", a.authorize(a.openLiteSpeedPHPInfo))
	m.HandleFunc("POST /api/docker/projects/{id}/openlitespeed-config-check", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" || r.ContentLength != 0 {
			fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目标识或请求参数无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 32*time.Second)
		defer cancel()
		var result OpenLiteSpeedConfigReport
		path := "/v1/docker/projects/" + id + "/openlitespeed-config-check"
		if err := a.Executor.Call(ctx, http.MethodPost, path, nil, &result); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, result.ObservedAt)
		if result.ProjectID != id || timeErr != nil || result.ExitCode == nil || *result.ExitCode < 0 || *result.ExitCode > 2 ||
			result.Errors < 0 || result.Warnings < 0 {
			fail(w, http.StatusBadGateway, "OpenLiteSpeed 配置检查结果无法核对")
			return
		}
		send(w, http.StatusOK, result)
	}))

	m.HandleFunc("GET /api/docker/projects/{id}/openlitespeed-listeners", a.authorize(func(w http.ResponseWriter, r *http.Request, _ identity) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !ValidID(id) || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目标识或查询参数无效")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 17*time.Second)
		defer cancel()
		var result OpenLiteSpeedListenerReport
		if err := a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+id+"/openlitespeed-listeners", nil, &result); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		_, timeErr := time.Parse(time.RFC3339Nano, result.ObservedAt)
		if result.ProjectID != id || timeErr != nil || !validComposeHTTPListener(result.Website) ||
			!validComposeHTTPListener(result.WebAdmin) || result.Website.TLS != nil || result.WebAdmin.Port != result.Website.Port+1 {
			fail(w, http.StatusBadGateway, "OpenLiteSpeed 监听检查结果无法核对")
			return
		}
		send(w, http.StatusOK, result)
	}))
}

func openLiteSpeedTemplateAppVersion(template string) string {
	switch template {
	case OpenLiteSpeed194Template:
		return openLiteSpeed194AppVersion
	case OpenLiteSpeed194PHP8337Template:
		return openLiteSpeed194PHP8337AppVersion
	}
	return ""
}

// Docker must leave a new admin volume empty so the image's default password
// is replaced before the first start. Existing volumes keep their accounts.
const openLiteSpeedBootstrap = `set -eu
if [ -z "$(ls -A /usr/local/lsws/conf)" ]; then cp -R /usr/local/lsws/.conf/. /usr/local/lsws/conf/; fi
admin_dir=/usr/local/lsws/admin/conf
pending="$admin_dir/.yunzhan-admin-initializing"
if [ -z "$(ls -A "$admin_dir")" ]; then
  (umask 077; mkdir "$pending")
fi
if [ -d "$pending" ] && [ ! -L "$pending" ]; then
  [ ! -L "$admin_dir/htpasswd" ] && [ ! -L "$pending/htpasswd" ] || exit 1
  cp -R /usr/local/lsws/admin/.conf/. "$admin_dir/"
  HASH=$(/usr/local/lsws/admin/fcgi-bin/admin_php -q /usr/local/lsws/admin/misc/htpasswd.php "$CLOUDSTACK_ADMIN_PASSWORD")
  [ -n "$HASH" ]
  (umask 077; printf 'admin:%s\n' "$HASH" > "$pending/htpasswd")
  mv -f "$pending/htpasswd" "$admin_dir/htpasswd"
  rmdir "$pending"
fi
if [ ! -s "$admin_dir/htpasswd" ] || [ -L "$admin_dir/htpasswd" ]; then
  echo 'OpenLiteSpeed WebAdmin credential file is missing or invalid' >&2
  exit 1
fi
if [ ! -d /var/www/vhosts/cloudstack/html ]; then
  mkdir -p /var/www/vhosts/cloudstack
  cp -R /usr/local/lsws/Example/. /var/www/vhosts/cloudstack/
fi
sed -i 's#vhRoot[[:space:]]*Example/#vhRoot /var/www/vhosts/cloudstack/#' /usr/local/lsws/conf/httpd_config.conf
exec /entrypoint.sh
`

// This exact command identifies older projects produced by the panel. Keep
// arbitrary Compose files and projects with a different image out of migration.
const previousOpenLiteSpeedBootstrap = `set -eu
if [ -z "$(ls -A /usr/local/lsws/conf)" ]; then cp -R /usr/local/lsws/.conf/. /usr/local/lsws/conf/; fi
if [ -z "$(ls -A /usr/local/lsws/admin/conf)" ]; then cp -R /usr/local/lsws/admin/.conf/. /usr/local/lsws/admin/conf/; fi
if [ ! -d /var/www/vhosts/cloudstack/html ]; then
  mkdir -p /var/www/vhosts/cloudstack
  cp -R /usr/local/lsws/Example/. /var/www/vhosts/cloudstack/
fi
sed -i 's#vhRoot[[:space:]]*Example/#vhRoot /var/www/vhosts/cloudstack/#' /usr/local/lsws/conf/httpd_config.conf
HASH=$(/usr/local/lsws/admin/fcgi-bin/admin_php -q /usr/local/lsws/admin/misc/htpasswd.php "$CLOUDSTACK_ADMIN_PASSWORD")
printf 'admin:%s\n' "$HASH" > /usr/local/lsws/admin/conf/htpasswd
chmod 600 /usr/local/lsws/admin/conf/htpasswd
exec /entrypoint.sh
`

const previousOpenLiteSpeedAdminVolume = "      - admin-conf:/usr/local/lsws/admin/conf\n"
const openLiteSpeedAdminVolume = `      - type: volume
        source: admin-conf
        target: /usr/local/lsws/admin/conf
        volume:
          nocopy: true
`

// A new managed project publishes WebAdmin only on the host's loopback.
// Initialize the vendor marker with its credential, then respect its volume
// state on subsequent boots.
const openLiteSpeed194AdminMarker = `  marker="$admin_dir/enable_webadmin"
  [ ! -L "$marker" ] || exit 1
  if [ ! -e "$marker" ]; then
    (umask 077; set -C; : > "$marker")
  fi
`

var openLiteSpeed194Bootstrap = strings.Replace(openLiteSpeedBootstrap,
	"  rmdir \"$pending\"\n", openLiteSpeed194AdminMarker+"  rmdir \"$pending\"\n", 1)

func openLiteSpeedComposeCommand(bootstrap string) string {
	return "    command: [" + strconv.Quote(strings.ReplaceAll(bootstrap, "$", "$$")) + "]\n"
}

func openLiteSpeedCompose(template string, port int, password string) string {
	image, bootstrap := openLiteSpeedTemplateImage(template), openLiteSpeedBootstrap
	if IsOpenLiteSpeed194Template(template) {
		bootstrap = openLiteSpeed194Bootstrap
	}
	return fmt.Sprintf(`services:
  openlitespeed:
    image: %s
    restart: unless-stopped
    entrypoint: ["/bin/sh", "-c"]
%s    environment:
      CLOUDSTACK_ADMIN_PASSWORD: "%s"
    mem_limit: 512m
    ports:
      - "127.0.0.1:%d:8088"
      - "127.0.0.1:%d:7080"
    volumes:
      - server-conf:/usr/local/lsws/conf
%s      - site-data:/var/www/vhosts
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:8088/ >/dev/null"]
      interval: 15s
      timeout: 10s
      retries: 18
      start_period: 60s
volumes:
  server-conf: {}
  admin-conf: {}
  site-data: {}
`, image, openLiteSpeedComposeCommand(bootstrap), password, port, port+1, openLiteSpeedAdminVolume)
}

// The executor uses the reviewed file, including the two loopback bindings,
// before giving a new project access to the WebAdmin provisioning command.
func OpenLiteSpeed194ComposeMatches(template, source string, port int, password string) bool {
	return IsOpenLiteSpeed194Template(template) && port >= 1024 && port < 65535 && len(password) == 64 && ValidID(password[:32]) &&
		ValidID(password[32:]) && source == openLiteSpeedCompose(template, port, password)
}

// UpgradeOpenLiteSpeedAdminCompose changes only the known older bootstrap and
// admin mount in a generated, digest-pinned project.
func UpgradeOpenLiteSpeedAdminCompose(source string) (string, bool) {
	oldCommand := openLiteSpeedComposeCommand(previousOpenLiteSpeedBootstrap)
	if strings.Count(source, oldCommand) != 1 ||
		strings.Count(source, previousOpenLiteSpeedAdminVolume) != 1 ||
		strings.Count(source, "    image: "+dockerOpenLiteSpeedImage+"\n") != 1 {
		return source, false
	}
	source = strings.Replace(source, oldCommand, openLiteSpeedComposeCommand(openLiteSpeedBootstrap), 1)
	return strings.Replace(source, previousOpenLiteSpeedAdminVolume, openLiteSpeedAdminVolume, 1), true
}

// OpenLiteSpeedAdminCommandVersion identifies the exact managed container
// command. An unfamiliar command cannot be adopted into a credential migration.
func OpenLiteSpeedAdminCommandVersion(image string, command []string) int {
	if image != dockerOpenLiteSpeedImage || len(command) != 1 {
		return 0
	}
	switch command[0] {
	case previousOpenLiteSpeedBootstrap:
		return 1
	case openLiteSpeedBootstrap:
		return 2
	default:
		return 0
	}
}
