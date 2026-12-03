//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const gatewayMainConfig = "/etc/panel/gateway/nginx.conf"
const gatewayModePath = "/etc/panel/gateway/mode.json"
const gatewayRecoveryTimer = "panel-gateway-recovery.timer"
const gatewayLegacyInclude = "  include /etc/panel/panel-access.conf;\n"

type gatewayMode struct {
	Format int    `json:"format"`
	Mode   string `json:"mode"`
}
type gatewayMigration struct {
	Format           int              `json:"format"`
	ID               string           `json:"id"`
	State            string           `json:"state"`
	PreviousMain     []byte           `json:"previous_main"`
	CandidateMainSHA string           `json:"candidate_main_sha256"`
	AccessSHA        string           `json:"access_sha256"`
	NginxActive      bool             `json:"nginx_active"`
	Access           core.PanelAccess `json:"access"`
	UpdatedAt        string           `json:"updated_at"`
}

func gatewayTerminal(state string) bool { return state == "committed" || state == "rolled_back" }
func gatewayRead(path string, max int64) ([]byte, error) {
	if _, err := os.Lstat(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := ownedRuntimePath(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	if err := ownedRuntimePath(path, false); err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || info.Nlink != 1 || st.Size() > max {
		return nil, errors.New("gateway file size or link count is unsafe")
	}
	return os.ReadFile(path)
}
func gatewayDecode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return errors.New("gateway record must contain one JSON object")
	}
	return nil
}
func (s *Service) panelGatewayIndependent() (bool, error) {
	b, err := gatewayRead(s.systemPath(gatewayModePath), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var mode gatewayMode
	if err = gatewayDecode(b, &mode); err != nil {
		return false, err
	}
	if mode.Format != 1 || mode.Mode != "independent" {
		return false, errors.New("unknown gateway mode; preserve configuration")
	}
	return true, nil
}
func (s *Service) gatewayJournalPath() string {
	return filepath.Join(s.Config.StateDir, "panel-gateway-migration.json")
}
func (s *Service) readGatewayMigration() (gatewayMigration, error) {
	var j gatewayMigration
	b, err := gatewayRead(s.gatewayJournalPath(), 512*1024)
	if err != nil {
		return j, err
	}
	if err = gatewayDecode(b, &j); err != nil {
		return j, err
	}
	if j.Format != 1 || !core.ValidID(j.ID) || len(j.PreviousMain) == 0 || len(j.PreviousMain) > 256*1024 || strings.Count(string(j.PreviousMain), gatewayLegacyInclude) != 1 || core.Hash(strings.Replace(string(j.PreviousMain), gatewayLegacyInclude, "", 1)) != j.CandidateMainSHA || len(j.AccessSHA) != 64 {
		return j, errors.New("invalid gateway migration snapshot")
	}
	switch j.State {
	case "prepared", "transferred", "restoring", "committed", "rolled_back":
	default:
		return j, errors.New("invalid gateway migration state")
	}
	if _, err = renderPanelAccess(j.Access); err != nil {
		return j, err
	}
	return j, nil
}
func (s *Service) saveGatewayMigration(j gatewayMigration) error {
	j.UpdatedAt = core.Now()
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return atomicWrite(s.gatewayJournalPath(), b, 0600)
}
func (s *Service) gatewayPendingGuard() error {
	if err := s.panelAccessPendingGuard(); err != nil {
		return err
	}
	return s.gatewayMigrationPendingGuard()
}
func (s *Service) gatewayMigrationPendingGuard() error {
	j, err := s.readGatewayMigration()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("面板入口迁移记录无法核验，暂不修改共享 Web 配置：%w", err)
	}
	if !gatewayTerminal(j.State) {
		return fmt.Errorf("面板入口迁移 %s 尚待恢复，暂不修改共享 Web 配置", j.ID)
	}
	independent, modeErr := s.panelGatewayIndependent()
	if modeErr != nil {
		return modeErr
	}
	if (j.State == "committed") != independent {
		return errors.New("gateway mode and terminal migration record disagree")
	}
	return nil
}
func (s *Service) rejectWebsiteGatewayInclude() error {
	independent, err := s.panelGatewayIndependent()
	if err != nil {
		return err
	}
	if !independent {
		return nil
	}
	b, err := gatewayRead(s.Config.NginxConf, 256*1024)
	if err != nil {
		return err
	}
	if strings.Contains(string(b), panelAccessConfig) {
		return errors.New("网站配置不能重新加载独立面板入口；请保留迁移后的配置")
	}
	return nil
}

const legacyGatewayLogDirectory = "/var/log/panel-gateway"
const privateGatewayLogDirectory = "/var/lib/panel-gateway"

func (s *Service) privateLogsLayout() (bool, error) {
	if _, err := os.Lstat(s.systemPath(privateGatewayLogDirectory)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	for _, path := range []string{"/var", "/var/lib", privateGatewayLogDirectory} {
		if err := ownedRuntimePath(s.systemPath(path), true); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (s *Service) gatewayLogConfiguration() (string, string, error) {
	private, err := s.privateLogsLayout()
	if err != nil {
		return "", "", err
	}
	if !private {
		return legacyGatewayLogDirectory, PanelGatewayMainConfiguration(), nil
	}
	image := strings.Replace(PanelGatewayMainConfiguration(), legacyGatewayLogDirectory+"/error.log", privateGatewayLogDirectory+"/error.log", 1)
	return privateGatewayLogDirectory, image, nil
}

func (s *Service) gatewayTemplateCheck() error {
	b, err := gatewayRead(s.systemPath(gatewayMainConfig), 64*1024)
	if err != nil {
		return err
	}
	_, expected, err := s.gatewayLogConfiguration()
	if err != nil {
		return err
	}
	if string(b) != expected {
		return errors.New("独立网关主配置与受管模板不一致")
	}
	_, err = gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	return err
}
func (s *Service) gatewayHealth(ctx context.Context) error {
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", s.systemPath("/run/panel-gateway/health.sock"))
	}}
	client := &http.Client{Timeout: 2 * time.Second, Transport: transport}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(8 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://gateway/health", nil)
		res, err := client.Do(req)
		if err == nil {
			b, e := io.ReadAll(io.LimitReader(res.Body, 256))
			res.Body.Close()
			if e == nil && res.StatusCode == 200 && strings.TrimSpace(string(b)) == `{"component":"panel-gateway","format":2}` {
				return nil
			}
			err = errors.New("gateway health marker mismatch")
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (s *Service) gatewayProcessCheck(ctx context.Context) error {
	state, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "panel-gateway", "--property=ActiveState", "--value")
	if err != nil {
		return err
	}
	if strings.TrimSpace(state) != "active" {
		return errors.New("independent panel gateway is not active")
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "panel-gateway", "--property=MainPID", "--value")
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || pid <= 0 {
		return errors.New("gateway main PID unavailable")
	}
	exe, err := os.Readlink(s.systemPath(fmt.Sprintf("/proc/%d/exe", pid)))
	if err != nil || exe != "/usr/sbin/nginx" {
		return errors.New("gateway is not running the fixed distribution binary")
	}
	return s.gatewayHealth(ctx)
}
func (s *Service) verifyGatewayAccess(ctx context.Context, v core.PanelAccess) error {
	if s.recoveryAccessVerifier != nil {
		return s.recoveryAccessVerifier(ctx, v)
	}
	return verifyGatewayAccessOrdinary(ctx, v)
}

func verifyGatewayAccessOrdinary(ctx context.Context, v core.PanelAccess) error {
	if v.HTTPEnabled {
		if err := verifyPanelPublicHTTP(ctx, v); err != nil {
			return err
		}
	}
	if v.HTTPSEnabled {
		cert, err := LoadCertificate(v.CertificateID)
		if err != nil {
			return err
		}
		if err = cert.ValidateDomains(v.Domain, nil, time.Now()); err != nil {
			return err
		}
		if err = verifyPanelHTTPS(ctx, v, cert); err != nil {
			return err
		}
	}
	return nil
}

// Only a Root receipt for the currently published installer candidate may
// probe a staging Core. Ordinary access changes retain normal HTTP checks.
func (s *Service) gatewayInstallerStaging() (bool, error) {
	if os.Getenv("PANEL_INSTALLER_STAGING") != "1" {
		return false, nil
	}
	b, err := gatewayRead(s.systemPath("/var/lib/panel-installer/core-staging.env"), 128)
	fresh := err == nil && string(b) == "PANEL_INSTALLER_STAGING=1\nPANEL_INSTALLER_FIRST_BOOTSTRAP=1\n"
	if err != nil || (!fresh && string(b) != "PANEL_INSTALLER_STAGING=1\n") {
		return false, errors.New("installer staging receipt missing or changed")
	}
	path := "/var/lib/panel-installer/website.json"
	if fresh {
		path = "/var/lib/panel-installer/first.json"
	}
	b, err = gatewayRead(s.systemPath(path), 256*1024)
	if err != nil {
		return false, err
	}
	var receipt struct {
		Format    int    `json:"format"`
		Kind      string `json:"kind"`
		Nonce     string `json:"nonce"`
		Phase     string `json:"phase"`
		Candidate string `json:"candidate"`
		Update    struct {
			Shared    json.RawMessage `json:"shared"`
			Candidate string          `json:"candidate"`
		} `json:"update"`
	}
	if err = json.Unmarshal(b, &receipt); err != nil || receipt.Phase != "published" {
		return false, errors.New("gateway staging requires a committed transaction")
	}
	if fresh {
		if receipt.Format != 1 || receipt.Kind != "first-install" || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(receipt.Nonce) || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`).MatchString(receipt.Candidate) {
			return false, errors.New("invalid committed first-install staging receipt")
		}
	} else if receipt.Format != 2 || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(receipt.Nonce) || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`).MatchString(receipt.Candidate) || receipt.Update.Candidate != s.systemPath("/opt/panel/releases/"+receipt.Candidate) {
		return false, errors.New("gateway staging requires a committed update transaction")
	}
	current, err := os.Readlink(s.systemPath("/opt/panel/current"))
	if err != nil || current != s.systemPath("/opt/panel/releases/"+receipt.Candidate) || filepath.Base(current) != receipt.Candidate {
		return false, errors.New("gateway staging candidate changed")
	}
	return true, nil
}

func verifyStagedGateway(ctx context.Context, client *http.Client, base, prefix string, denyBare bool) error {
	request := func(path string) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, err
		}
		return client.Do(r)
	}
	if denyBare {
		for _, path := range []string{"/", "/api/ready", "/assets/", "/wrong-entry/"} {
			response, err := request(path)
			if err != nil {
				return err
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNotFound {
				return errors.New("staged gateway admitted a bare entry")
			}
		}
	}
	for _, path := range []string{prefix + "/", prefix + "/api/health"} {
		response, err := request(path)
		if err != nil {
			return err
		}
		var body struct {
			Error string `json:"error"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" || response.Header.Get("Cache-Control") != "no-store" || body.Error != "面板正在验证更新，请稍后重试" {
			return errors.New("staged gateway did not preserve Core admission barrier")
		}
	}
	response, err := request(prefix + "/api/ready")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var ready struct {
		Status   string `json:"status"`
		Executor string `json:"executor"`
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&ready); err != nil || response.StatusCode != http.StatusOK || ready.Status != "ok" || ready.Executor != "ready" {
		return errors.New("staged gateway Core/executor readiness failed")
	}
	return nil
}

func (s *Service) verifyMigrationAccess(ctx context.Context, v core.PanelAccess) error {
	staged, err := s.gatewayInstallerStaging()
	if err != nil {
		return err
	}
	if !staged {
		return s.verifyGatewayAccess(ctx, v)
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	probe := func(base, prefix string, port int, tlsConfig *tls.Config, denyBare bool) error {
		transport := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return verifyStagedGateway(ctx, client, base, prefix, denyBare)
	}
	if v.HTTPEnabled {
		if err = probe("http://"+net.JoinHostPort(v.HTTPIP, strconv.Itoa(v.HTTPPort)), "/"+v.HTTPEntry, v.HTTPPort, nil, true); err != nil {
			return err
		}
	}
	if v.HTTPSEnabled {
		cert, err := LoadCertificate(v.CertificateID)
		if err != nil {
			return err
		}
		if err = cert.ValidateDomains(v.Domain, nil, time.Now()); err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cert.PEM)) {
			return errors.New("staged gateway certificate is not trusted")
		}
		return probe("https://"+net.JoinHostPort(v.Domain, strconv.Itoa(v.Port)), "", v.Port, &tls.Config{ServerName: v.Domain, RootCAs: pool, MinVersion: tls.VersionTLS12}, false)
	}
	return nil
}
func gatewayRootService() *Service {
	return New(Config{SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", StateDir: "/var/lib/panel-executor", NginxBin: "/usr/sbin/nginx", NginxConf: "/etc/nginx/nginx.conf"})
}
func (s *Service) gatewayCurrentAccess() (core.PanelAccess, error) {
	db, err := sql.Open("sqlite", "file:"+s.systemPath("/var/lib/panel/panel.db")+"?mode=ro")
	if err != nil {
		return core.PanelAccess{}, err
	}
	defer db.Close()
	return (&core.Store{DB: db}).PanelAccess()
}

// Only these operations are service entrypoints; no caller-selected binary,
// configuration path, PID or command is accepted.
func GatewayCommand(mode string) error {
	if os.Geteuid() != 0 {
		return errors.New("gateway operation requires root")
	}
	s := gatewayRootService()
	if err := s.gatewayTemplateCheck(); err != nil {
		return err
	}
	args := []string{"/usr/sbin/nginx", "-c", gatewayMainConfig}
	switch mode {
	case "test":
		args = append(args, "-t")
	case "start":
		args = append(args, "-g", "daemon on; master_process on;")
	default:
		return errors.New("invalid gateway operation")
	}
	return syscall.Exec("/usr/sbin/nginx", args, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"})
}
func (s *Service) restoreGatewayMigration(ctx context.Context, j gatewayMigration) error {
	if gatewayTerminal(j.State) {
		return nil
	}
	b, err := gatewayRead(s.Config.NginxConf, 256*1024)
	if err != nil {
		return err
	}
	sha := core.Hash(string(b))
	if sha != core.Hash(string(j.PreviousMain)) && sha != j.CandidateMainSHA {
		return errors.New("网站主配置已有其他修改，保留迁移记录供核对")
	}
	access, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return err
	}
	if core.Hash(string(access)) != j.AccessSHA {
		return errors.New("面板入口已变化，拒绝覆盖并保留待恢复记录")
	}
	if mode, e := s.panelGatewayIndependent(); e != nil {
		return e
	} else if mode {
		b, e := gatewayRead(s.systemPath(gatewayModePath), 4096)
		expected, _ := json.Marshal(gatewayMode{Format: 1, Mode: "independent"})
		if e != nil || !bytes.Equal(b, expected) {
			return errors.New("gateway mode changed; preserve for inspection")
		}
	}
	j.State = "restoring"
	if err = s.saveGatewayMigration(j); err != nil {
		return err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", "panel-gateway"); err != nil {
		return err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "panel-gateway"); err != nil {
		return err
	}
	if err = atomicWrite(s.Config.NginxConf, j.PreviousMain, 0644); err != nil {
		return err
	}
	if err = os.Remove(s.systemPath(gatewayModePath)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err = s.checkNginxConfig(ctx); err != nil {
		return err
	}
	action := "stop"
	if j.NginxActive {
		action = "restart"
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", action, "nginx"); err != nil {
		return err
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "nginx", "--property=ActiveState", "--value")
	if err != nil {
		return err
	}
	expected := "inactive"
	if j.NginxActive {
		expected = "active"
	}
	if strings.TrimSpace(raw) != expected {
		return errors.New("原网站服务状态未恢复")
	}
	if j.NginxActive {
		if err = s.verifyMigrationAccess(ctx, j.Access); err != nil {
			return fmt.Errorf("旧控制入口尚未实际恢复：%w", err)
		}
	}
	j.State = "rolled_back"
	if err = s.saveGatewayMigration(j); err != nil {
		return err
	}
	_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", gatewayRecoveryTimer)
	return err
}
func RecoverPanelGateway() error {
	if os.Geteuid() != 0 {
		return errors.New("gateway recovery requires root")
	}
	s := gatewayRootService()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err = s.recoverPanelAccess(ctx, ""); err != nil {
		return err
	}
	j, err := s.readGatewayMigration()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.restoreGatewayMigration(ctx, j)
}
func MigratePanelGateway() error {
	if os.Geteuid() != 0 {
		return errors.New("gateway migration requires root")
	}
	s := gatewayRootService()
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	unlock, err := s.lockWebInspectionContext(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	independent, err := s.panelGatewayIndependent()
	if err != nil {
		return err
	}
	v, err := s.gatewayCurrentAccess()
	if err != nil {
		return err
	}
	if independent {
		if err = s.rejectWebsiteGatewayInclude(); err != nil {
			return err
		}
		if err = s.gatewayTemplateCheck(); err != nil {
			return err
		}
		if err = s.gatewayProcessCheck(ctx); err != nil {
			return err
		}
		return s.verifyMigrationAccess(ctx, v)
	}
	if err := s.requireSharedWAFForHotMutation(); err != nil {
		return err
	}
	old, err := gatewayRead(s.Config.NginxConf, 256*1024)
	if err != nil {
		return err
	}
	if strings.Count(string(old), gatewayLegacyInclude) != 1 {
		return errors.New("旧网站主配置没有唯一受管入口，必须先核对配置")
	}
	access, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return err
	}
	rendered, err := renderPanelAccess(v)
	if err != nil {
		return err
	}
	legacy, legacyErr := renderPanelAccessLegacyHTTP(v)
	preShare, preShareErr := renderPanelAccessPreShare(v)
	preRelative, preRelativeErr := renderPanelAccessPreRelativeRedirect(v)
	if string(access) != rendered && (legacyErr != nil || string(access) != legacy) && (preShareErr != nil || string(access) != preShare) && (preRelativeErr != nil || string(access) != preRelative) {
		return errors.New("入口文件与已提交数据库配置不同，先完成或恢复原入口任务")
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "panel-gateway", "--property=ActiveState", "--value")
	if err != nil {
		return err
	}
	if strings.TrimSpace(raw) != "inactive" {
		return errors.New("未知网关进程已经存在，拒绝接管")
	}
	enabled, _ := s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "panel-gateway")
	if strings.TrimSpace(enabled) != "disabled" {
		return errors.New("网关已被其他配置启用，拒绝接管")
	}
	raw, err = s.Config.Run(ctx, "/usr/bin/systemctl", "show", "nginx", "--property=ActiveState", "--value")
	if err != nil {
		return err
	}
	active := strings.TrimSpace(raw)
	if active != "active" && active != "inactive" {
		return errors.New("网站 Nginx 状态不明确，暂不迁移")
	}
	if previous, e := s.readGatewayMigration(); e == nil {
		if !gatewayTerminal(previous.State) {
			return errors.New("previous migration remains unresolved")
		}
		dir := filepath.Join(s.Config.StateDir, "panel-gateway-history")
		if err = os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err = ownedRuntimePath(dir, true); err != nil {
			return err
		}
		dst := filepath.Join(dir, previous.ID+".json")
		b, _ := json.Marshal(previous)
		if existing, e := gatewayRead(dst, 512*1024); e == nil {
			if !bytes.Equal(existing, b) {
				return errors.New("gateway history conflict")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		} else if err = atomicWrite(dst, b, 0600); err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	dir := s.systemPath("/etc/panel/gateway")
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err = ownedRuntimePath(dir, true); err != nil {
		return err
	}
	logs, expected, err := s.gatewayLogConfiguration()
	if err != nil {
		return err
	}
	if b, e := gatewayRead(s.systemPath(gatewayMainConfig), 64*1024); e == nil {
		if string(b) != expected {
			return errors.New("custom gateway configuration must be reviewed before migration")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, path := range []string{"/run/panel-gateway", logs, "/var/cache/panel-gateway"} {
		if err = os.MkdirAll(s.systemPath(path), 0755); err != nil {
			return err
		}
		if err = ownedRuntimePath(s.systemPath(path), true); err != nil {
			return err
		}
	}
	if err = atomicWrite(s.systemPath(gatewayMainConfig), []byte(expected), 0640); err != nil {
		return err
	}
	candidate := strings.Replace(string(old), gatewayLegacyInclude, "", 1)
	j := gatewayMigration{Format: 1, ID: core.ID(), State: "prepared", PreviousMain: old, CandidateMainSHA: core.Hash(candidate), AccessSHA: core.Hash(string(access)), NginxActive: active == "active", Access: v}
	if err = s.saveGatewayMigration(j); err != nil {
		return err
	}
	fail := func(cause error) error {
		recovery, stop := context.WithTimeout(context.Background(), 60*time.Second)
		defer stop()
		current, e := s.readGatewayMigration()
		if e != nil {
			return errors.Join(cause, e)
		}
		if current.State == "committed" {
			return fmt.Errorf("gateway is committed; post-commit error requires verification, no legacy rollback was claimed: %w", cause)
		}
		if e = s.restoreGatewayMigration(recovery, current); e != nil {
			return errors.Join(cause, fmt.Errorf("独立恢复仍待核对：%w", e))
		}
		return fmt.Errorf("迁移失败，已核对恢复原入口：%w", cause)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "start", gatewayRecoveryTimer); err != nil {
		return fail(err)
	}
	if _, err = s.validateNginxFile(ctx, "/usr/sbin/nginx", gatewayMainConfig); err != nil {
		return fail(err)
	}
	if err = atomicWrite(s.Config.NginxConf, []byte(candidate), 0644); err != nil {
		return fail(err)
	}
	if _, err = s.checkNginxConfig(ctx); err != nil {
		return fail(err)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", "nginx"); err != nil {
		return fail(err)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "start", "panel-gateway"); err != nil {
		return fail(err)
	}
	j.State = "transferred"
	if err = s.saveGatewayMigration(j); err != nil {
		return fail(err)
	}
	if err = s.gatewayProcessCheck(ctx); err != nil {
		return fail(err)
	}
	if err = s.verifyMigrationAccess(ctx, v); err != nil {
		return fail(err)
	}
	if j.NginxActive {
		if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "start", "nginx"); err != nil {
			return fail(err)
		}
	}
	mode, _ := json.Marshal(gatewayMode{Format: 1, Mode: "independent"})
	if err = atomicWrite(s.systemPath(gatewayModePath), mode, 0600); err != nil {
		return fail(err)
	}
	if err = s.rejectWebsiteGatewayInclude(); err != nil {
		return fail(err)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "panel-gateway"); err != nil {
		return fail(err)
	}
	j.State = "committed"
	if err = s.saveGatewayMigration(j); err != nil {
		return fail(err)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", gatewayRecoveryTimer); err != nil {
		return err
	}
	return nil
}
