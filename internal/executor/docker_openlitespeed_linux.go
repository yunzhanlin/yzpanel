//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

const openLiteSpeedPreviousCompose = "compose.before-webadmin-init.yaml"

// The Compose job's existing mutation lock covers the retained source,
// replacement and subsequent Docker operation.
func reconcileOpenLiteSpeedAdmin(ctx context.Context, metadata composeMetadata, dir string) (bool, error) {
	d, err := openComposeUpdateDirectory(dockerProjects, metadata.ID)
	if err != nil {
		return false, err
	}
	defer d.Close()
	source, sourceInfo, err := d.read("compose.yaml", 48*1024)
	if err != nil {
		return false, err
	}
	next, legacy := core.UpgradeOpenLiteSpeedAdminCompose(string(source))
	_, backupErr := d.root.Lstat(openLiteSpeedPreviousCompose)
	if !legacy && errors.Is(backupErr, os.ErrNotExist) {
		return false, nil
	}
	if backupErr == nil {
		backup, _, err := d.read(openLiteSpeedPreviousCompose, 48*1024)
		if err != nil {
			return false, err
		}
		expected, known := core.UpgradeOpenLiteSpeedAdminCompose(string(backup))
		if !known || (legacy && !bytes.Equal(backup, source)) || (!legacy && expected != string(source)) {
			return false, errors.New("OpenLiteSpeed 的原 Compose 配置与当前迁移状态不一致")
		}
	} else if !errors.Is(backupErr, os.ErrNotExist) {
		return false, backupErr
	}

	recreate, err := openLiteSpeedAdminNeedsRecreate(ctx, metadata)
	if err != nil || !legacy {
		return recreate, err
	}
	staging, err := os.MkdirTemp(dir, ".webadmin-init-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(staging)
	if err := atomicWrite(filepath.Join(staging, "compose.yaml"), []byte(next), 0o600); err != nil {
		return false, err
	}
	config, err := validateComposeFile(ctx, metadata, staging, next)
	if err != nil {
		return false, err
	}
	port, err := dualTemplatePort(config, "openlitespeed")
	if err != nil || port != metadata.HostPort || len(config.Services) != 1 {
		return false, errors.New("OpenLiteSpeed 迁移改变了原服务或监听端口")
	}
	actual, actualInfo, err := d.read("compose.yaml", 48*1024)
	if err != nil || !sameComposeUpdateFile(sourceInfo, actualInfo) || !bytes.Equal(source, actual) {
		return false, errors.New("OpenLiteSpeed 原 Compose 配置在迁移期间发生变化")
	}
	if errors.Is(backupErr, os.ErrNotExist) {
		if err := atomicWrite(filepath.Join(dir, openLiteSpeedPreviousCompose), source, 0o600); err != nil {
			return false, err
		}
	}
	if err := atomicWrite(filepath.Join(dir, "compose.yaml"), []byte(next), 0o600); err != nil {
		return false, err
	}
	return recreate, nil
}

func composeServiceContainerID(ctx context.Context, metadata composeMetadata, service string) (string, error) {
	filters, _ := json.Marshal(map[string][]string{"label": {
		"com.docker.compose.project=" + metadata.Engine,
		"com.docker.compose.service=" + service,
	}})
	var containers []struct {
		ID string `json:"Id"`
	}
	if _, err := dockerRequest(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(filters)), nil, &containers, 256*1024); err != nil {
		return "", err
	}
	if len(containers) == 0 {
		return "", nil
	}
	if len(containers) != 1 || !core.ValidDockerContainerID(containers[0].ID) {
		return "", errors.New("无法唯一核对受管容器")
	}
	return containers[0].ID, nil
}

func openLiteSpeedAdminNeedsRecreate(ctx context.Context, metadata composeMetadata) (bool, error) {
	id, err := composeServiceContainerID(ctx, metadata, "openlitespeed")
	if err != nil || id == "" {
		return err == nil, err
	}
	var existing struct {
		ID     string `json:"Id"`
		Config struct {
			Image  string            `json:"Image"`
			Cmd    []string          `json:"Cmd"`
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if _, err := dockerRequest(ctx, http.MethodGet, "/containers/"+id+"/json", nil, &existing, 512*1024); err != nil {
		return false, err
	}
	if existing.ID != id || existing.Config.Labels["com.docker.compose.project"] != metadata.Engine ||
		existing.Config.Labels["com.docker.compose.service"] != "openlitespeed" {
		return false, errors.New("原 OpenLiteSpeed 容器身份发生变化")
	}
	switch core.OpenLiteSpeedAdminCommandVersion(existing.Config.Image, existing.Config.Cmd) {
	case 1:
		return true, nil
	case 2:
		return false, nil
	default:
		return false, errors.New("无法核对原 OpenLiteSpeed WebAdmin 启动命令")
	}
}

var openLiteSpeedListenerSlots = make(chan struct{}, 3)
var openLiteSpeedConfigSlot = make(chan struct{}, 1)
var errOpenLiteSpeedListenerIdentity = errors.New("无法核对 OpenLiteSpeed 容器及回环监听端口")

type composeHTTPContainer struct {
	ID     string `json:"Id"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
		Env    []string          `json:"Env"`
	} `json:"Config"`
	State struct {
		Status    string `json:"Status"`
		PID       int    `json:"Pid"`
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
	Network struct {
		Ports map[string][]composeUpdatePort `json:"Ports"`
	} `json:"NetworkSettings"`
}

func matchesOpenLiteSpeedListeners(ports map[string][]composeUpdatePort, port int) bool {
	for endpoint, listeners := range ports {
		if endpoint != "8088/tcp" && endpoint != "7080/tcp" && len(listeners) > 0 {
			return false
		}
	}
	website, admin := ports["8088/tcp"], ports["7080/tcp"]
	return port >= 1024 && port < 65535 && len(website) == 1 && len(admin) == 1 &&
		website[0].HostIP == "127.0.0.1" && website[0].HostPort == strconv.Itoa(port) &&
		admin[0].HostIP == "127.0.0.1" && admin[0].HostPort == strconv.Itoa(port+1)
}

func inspectOpenLiteSpeedListeners(ctx context.Context, project composeMetadata) (composeHTTPContainer, error) {
	var found composeHTTPContainer
	id, err := composeServiceContainerID(ctx, project, "openlitespeed")
	if err != nil || id == "" {
		return found, errOpenLiteSpeedListenerIdentity
	}
	raw, err := dockerRequest(ctx, http.MethodGet, "/containers/"+id+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &found) != nil {
		return found, errOpenLiteSpeedListenerIdentity
	}
	labels := found.Config.Labels
	_, startErr := time.Parse(time.RFC3339Nano, found.State.StartedAt)
	if found.ID != id || labels["com.docker.compose.project"] != project.Engine ||
		labels["com.docker.compose.service"] != "openlitespeed" || !strings.EqualFold(labels["com.docker.compose.oneoff"], "false") ||
		!core.MatchesPanelOpenLiteSpeedImage(project.TemplateID, found.Config.Image) || found.State.Status != "running" ||
		found.State.PID < 1 || startErr != nil || !matchesOpenLiteSpeedListeners(found.Network.Ports, project.HostPort) {
		return composeHTTPContainer{}, errOpenLiteSpeedListenerIdentity
	}
	return found, nil
}

func probeComposeHTTPListener(ctx context.Context, port int, useTLS bool) core.ComposeHTTPListenerStatus {
	status := core.ComposeHTTPListenerStatus{Port: port}
	if port < 1024 || port > 65535 {
		return status
	}
	scheme := "http"
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	if useTLS {
		scheme = "https"
		// WebAdmin uses a local certificate. This fixed loopback status probe
		// sends no secrets and does not follow redirects to other endpoints.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
	if err != nil {
		return status
	}
	start := time.Now()
	response, err := client.Do(req)
	status.ElapsedMillis = time.Since(start).Milliseconds()
	if err == nil {
		_ = response.Body.Close()
		status.HTTPStatus = response.StatusCode
		if useTLS && response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
			leaf := response.TLS.PeerCertificates[0]
			fingerprint := sha256.Sum256(leaf.Raw)
			status.TLS = &core.ComposeTLSListenerStatus{
				Protocol: tls.VersionName(response.TLS.Version), CertificateSHA256: hex.EncodeToString(fingerprint[:]),
				NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
			}
		}
	}
	return status
}

func withVerifiedOpenLiteSpeed(ctx context.Context, id string, observe func(composeMetadata, composeHTTPContainer) error) error {
	if !core.ValidID(id) {
		return errOpenLiteSpeedListenerIdentity
	}
	select {
	case openLiteSpeedListenerSlots <- struct{}{}:
		defer func() { <-openLiteSpeedListenerSlots }()
	default:
		return errors.New("OpenLiteSpeed 检查繁忙，请稍后重试")
	}
	dir, err := openComposeUpdateDirectory(dockerProjects, id)
	if err != nil {
		return errOpenLiteSpeedListenerIdentity
	}
	defer dir.Close()
	raw, info, err := dir.read("metadata.json", 16<<10)
	var project composeMetadata
	if err != nil || memcachedDaemonJSON(raw) != nil || json.Unmarshal(raw, &project) != nil ||
		project.ID != id || project.Engine != "panel_"+id[:12] || !core.IsOpenLiteSpeedTemplate(project.TemplateID) || project.Services != 1 {
		return errOpenLiteSpeedListenerIdentity
	}
	before, err := inspectOpenLiteSpeedListeners(ctx, project)
	if err != nil {
		return err
	}
	if err := observe(project, before); err != nil {
		return err
	}
	after, err := inspectOpenLiteSpeedListeners(ctx, project)
	current, currentInfo, readErr := dir.read("metadata.json", 16<<10)
	if err != nil || readErr != nil || before.ID != after.ID || before.State != after.State ||
		!sameComposeUpdateFile(info, currentInfo) || !bytes.Equal(raw, current) {
		return errors.New("检查期间 OpenLiteSpeed 项目已变化，请重新检查")
	}
	return nil
}

func readOpenLiteSpeedListeners(ctx context.Context, id string) (core.OpenLiteSpeedListenerReport, error) {
	var report core.OpenLiteSpeedListenerReport
	err := withVerifiedOpenLiteSpeed(ctx, id, func(project composeMetadata, _ composeHTTPContainer) error {
		report.Website = probeComposeHTTPListener(ctx, project.HostPort, false)
		report.WebAdmin = probeComposeHTTPListener(ctx, project.HostPort+1, true)
		return nil
	})
	if err != nil {
		return core.OpenLiteSpeedListenerReport{}, err
	}
	report.ProjectID, report.ObservedAt = id, core.Now()
	return report, nil
}

// A fixed wrapper attributes the result to the native binary. Docker start,
// timeout and transport failures cannot appear as a configuration rejection.
const openLiteSpeedConfigVerification = `
test -x /usr/local/lsws/bin/openlitespeed || exit 125
/usr/local/lsws/bin/openlitespeed -t 2>&1
rc=$?
case "$rc" in
0|1|2) printf '\nyunzhan-ols-config-exit:%s\n' "$rc" ;;
*) exit 125 ;;
esac
`

func checkOpenLiteSpeedConfig(ctx context.Context, id string) (core.OpenLiteSpeedConfigReport, error) {
	var report core.OpenLiteSpeedConfigReport
	// The native verifier uses a fixed diagnostics filename in the container.
	select {
	case openLiteSpeedConfigSlot <- struct{}{}:
		defer func() { <-openLiteSpeedConfigSlot }()
	default:
		return report, errors.New("OpenLiteSpeed 配置检查正在运行，请稍后重试")
	}
	err := withVerifiedOpenLiteSpeed(ctx, id, func(_ composeMetadata, instance composeHTTPContainer) error {
		cmd := exec.CommandContext(ctx, "/usr/bin/docker", "--host", "unix:///run/docker.sock", "exec",
			instance.ID, "/bin/sh", "-c", openLiteSpeedConfigVerification)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		output := &boundedBuffer{max: 64 << 10}
		cmd.Stdout, cmd.WaitDelay = output, time.Second
		if err := cmd.Run(); err != nil || output.truncated {
			return errors.New("OpenLiteSpeed 原生配置检查无法完成")
		}
		var resultFound bool
		for _, line := range strings.Split(output.String(), "\n") {
			if value, found := strings.CutPrefix(line, "yunzhan-ols-config-exit:"); found {
				code, err := strconv.Atoi(value)
				if resultFound || err != nil || code < 0 || code > 2 {
					return errors.New("OpenLiteSpeed 原生配置回执无法核对")
				}
				resultFound = true
				report.ExitCode = &code
			}
			switch {
			case strings.Contains(line, "[ERROR]"), strings.Contains(line, "[FATAL]"):
				report.Errors++
			case strings.Contains(line, "[WARN]"), strings.Contains(line, "[WARNING]"):
				report.Warnings++
			}
		}
		if !resultFound {
			return errors.New("OpenLiteSpeed 原生配置回执无法核对")
		}
		return nil
	})
	if err != nil {
		return core.OpenLiteSpeedConfigReport{}, err
	}
	report.ProjectID, report.ObservedAt = id, core.Now()
	return report, nil
}

func dockerOpenLiteSpeedRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/docker/projects/{id}/openlitespeed-sites", openLiteSpeedSitesRoute)
	m.HandleFunc("GET /v1/docker/projects/{id}/openlitespeed-configuration", openLiteSpeedConfigurationRoute)
	m.HandleFunc("GET /v1/docker/projects/{id}/openlitespeed-logs/{kind}", openLiteSpeedSiteLogRoute)
	m.HandleFunc("GET /v1/docker/projects/{id}/openlitespeed-php", openLiteSpeedPHPRoute)
	m.HandleFunc("POST /v1/docker/projects/{id}/openlitespeed-config-check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" || r.ContentLength != 0 {
			respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目标识或请求参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
		defer cancel()
		report, err := checkOpenLiteSpeedConfig(ctx, id)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})

	m.HandleFunc("GET /v1/docker/projects/{id}/openlitespeed-listeners", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		if !core.ValidID(id) || r.URL.RawQuery != "" {
			respond(w, http.StatusBadRequest, map[string]string{"error": "OpenLiteSpeed 项目标识或查询参数无效"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		report, err := readOpenLiteSpeedListeners(ctx, id)
		if err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusOK, report)
	})
}
