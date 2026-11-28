//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Service) intrusionSSHPorts(ctx context.Context) ([]int, error) {
	out, err := s.sshEffectiveConfiguration(ctx)
	if err != nil {
		return nil, fmt.Errorf("无法读取 SSH 实际端口，拒绝修改防入侵配置: %w", err)
	}
	ports := []int{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "port") {
			continue
		}
		if len(fields) != 2 {
			return nil, errors.New("SSH 实际端口格式无效，拒绝修改防入侵配置")
		}
		port, err := strconv.Atoi(fields[1])
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("SSH 实际端口无效，拒绝修改防入侵配置")
		}
		ports = append(ports, port)
	}
	ports = uniquePorts(ports)
	if len(ports) == 0 {
		return nil, errors.New("SSH 实际端口为空，拒绝套用默认端口")
	}
	sort.Ints(ports)
	if err := s.verifyIntrusionSSHListeners(ctx, ports); err != nil {
		return nil, err
	}
	return ports, nil
}

var intrusionSSHOwner = regexp.MustCompile(`\("sshd",pid=[1-9][0-9]*,fd=[0-9]+\)`)
var intrusionSocketOwner = regexp.MustCompile(`\("systemd",pid=1,fd=[0-9]+\)`)

func intrusionEndpointPort(endpoint string) (int, error) {
	colon := strings.LastIndexByte(endpoint, ':')
	if colon < 1 {
		return 0, errors.New("SSH 监听地址格式无效")
	}
	port, err := strconv.Atoi(endpoint[colon+1:])
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("SSH 监听端口格式无效")
	}
	return port, nil
}

// Compare the effective config with kernel listeners. A config edit without a
// reload must not publish a healthy protection record. Socket activation is
// accepted only when the active SSH socket, service and kernel owner agree.
func (s *Service) verifyIntrusionSSHListeners(ctx context.Context, ports []int) error {
	raw, err := s.Config.Run(ctx, "/usr/bin/ss", "-H", "-ltnp")
	if err != nil || len(raw) > 4*1024*1024 {
		return errors.New("无法完整读取 SSH 监听端口，拒绝修改防入侵配置")
	}
	ssh, socket := []int{}, []int{}
	lines := strings.Split(raw, "\n")
	if len(lines) > 4000 {
		return errors.New("监听信息超过核对上限")
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 5 || fields[0] != "LISTEN" {
			return errors.New("监听信息格式无效，拒绝猜测 SSH 状态")
		}
		owner := strings.Join(fields[5:], " ")
		isSSH, isSocket := intrusionSSHOwner.MatchString(owner), intrusionSocketOwner.MatchString(owner)
		if !isSSH && !isSocket {
			continue
		}
		port, err := intrusionEndpointPort(fields[3])
		if err != nil {
			return err
		}
		if isSSH {
			ssh = append(ssh, port)
		}
		if isSocket {
			socket = append(socket, port)
		}
	}
	state, stateErr := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "ssh.socket")
	if strings.TrimSpace(state) == "active" {
		if stateErr != nil {
			return errors.New("无法确认 SSH Socket 状态")
		}
		rows, err := s.Config.Run(ctx, "/usr/bin/systemctl", "list-sockets", "--all", "--show-types", "--no-legend", "--no-pager", "ssh.socket")
		if err != nil || len(rows) > 65536 {
			return errors.New("无法读取 SSH Socket 监听信息")
		}
		actual := []int{}
		for _, line := range strings.Split(rows, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) != 4 || fields[1] != "Stream" || fields[2] != "ssh.socket" || fields[3] != "ssh.service" && fields[3] != "sshd.service" {
				return errors.New("SSH Socket 未关联预期 SSH 服务")
			}
			port, err := intrusionEndpointPort(fields[0])
			if err != nil || !slices.Contains(socket, port) && !slices.Contains(ssh, port) {
				return errors.New("SSH Socket 与内核监听不一致")
			}
			actual = append(actual, port)
		}
		actual = uniquePorts(actual)
		sort.Ints(actual)
		// Explicitly reject a socket override that differs from sshd -T,
		// rather than silently protecting only one of the two port sets.
		if !slices.Equal(actual, ports) {
			return errors.New("SSH Socket 与有效端口配置不一致，请核对 Socket 配置")
		}
		ssh = append(ssh, actual...)
	} else if strings.TrimSpace(state) != "inactive" && strings.TrimSpace(state) != "failed" && strings.TrimSpace(state) != "unknown" {
		return errors.New("SSH Socket 状态尚未稳定，请稍后核对")
	}
	ssh = uniquePorts(ssh)
	sort.Ints(ssh)
	if !slices.Equal(ssh, ports) {
		return errors.New("SSH 有效配置与实际监听端口不一致，请重载 SSH 后重新保存")
	}
	return nil
}

func intrusionPortList(ports []int) string {
	values := make([]string, len(ports))
	for i, port := range ports {
		values[i] = strconv.Itoa(port)
	}
	return strings.Join(values, ",")
}

const intrusionJailFile = "zz-panel-intrusion.local"
const intrusionLegacyJailFile = "panel-intrusion.local"

func (s *Service) intrusionJailPath(name string) string {
	return s.systemPath("/etc/fail2ban/jail.d/" + name)
}

func (s *Service) registeredIntrusionPath(manifest softwareManifest) (string, error) {
	name := manifest.Previous["jail_file"]
	if name == "" && manifest.Version == "1.0" {
		name = intrusionLegacyJailFile
	}
	if name != intrusionJailFile && name != intrusionLegacyJailFile {
		return "", errors.New("防入侵安装记录的受管配置路径无效，拒绝猜测文件归属")
	}
	return s.intrusionJailPath(name), nil
}

func renderIntrusion(settings map[string]any, ports []int) string {
	return fmt.Sprintf("# managed by panel intrusion-prevention 1.1\n[sshd]\nenabled = true\nbackend = systemd\nport = %s\nmaxretry = %d\nfindtime = %dm\nbantime = %dm\n", intrusionPortList(ports), softwareInt(settings, "max_retry"), softwareInt(settings, "find_time_minutes"), softwareInt(settings, "ban_time_minutes"))
}

// Resolve Fail2ban's actual action parameters, including service aliases and
// numeric ranges. A running jail alone does not prove a custom SSH port is bound.
func intrusionActionCoversPorts(raw string, ports []int) bool {
	if len(raw) > 4096 || len(ports) == 0 {
		return false
	}
	type span struct{ first, last int }
	spans := []span{}
	for _, token := range strings.Split(strings.TrimSpace(raw), ",") {
		token = strings.TrimSpace(token)
		if first, last, ranged := strings.Cut(token, ":"); ranged {
			a, ea := strconv.Atoi(first)
			b, eb := strconv.Atoi(last)
			if ea != nil || eb != nil || a < 0 || b > 65535 || a > b {
				return false
			}
			spans = append(spans, span{a, b})
			continue
		}
		port, err := net.LookupPort("tcp", token)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
		spans = append(spans, span{port, port})
	}
	for _, port := range ports {
		covered := false
		for _, interval := range spans {
			covered = covered || port >= interval.first && port <= interval.last
		}
		if !covered {
			return false
		}
	}
	return true
}

func (s *Service) verifyIntrusionPorts(ctx context.Context, ports []int, path string) error {
	actual, err := s.intrusionSSHPorts(ctx)
	if err != nil {
		return err
	}
	if !slices.Equal(actual, ports) {
		return errors.New("SSH 端口在应用期间发生变化，请重新保存并应用")
	}
	if path != s.intrusionJailPath(intrusionJailFile) && path != s.intrusionJailPath(intrusionLegacyJailFile) {
		return errors.New("防入侵配置路径不在允许范围内")
	}
	if err := ordinary(path, false); err != nil {
		return errors.New("防入侵受管配置不可读取")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 65536 {
		return errors.New("防入侵受管配置不可读取")
	}
	portLines := 0
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "port" {
			continue
		}
		portLines++
		if strings.TrimSpace(value) != intrusionPortList(ports) {
			return errors.New("防入侵配置与当前 SSH 端口不一致，请保存并应用")
		}
	}
	if portLines != 1 {
		return errors.New("防入侵配置未明确记录 SSH 端口，请保存并应用")
	}
	out, err := s.Config.Run(ctx, "/usr/bin/fail2ban-client", "get", "sshd", "actions")
	if err != nil {
		return errors.New("无法读取 Fail2ban SSHD 封禁动作")
	}
	_, names, ok := strings.Cut(out, "following actions:\n")
	actions := strings.Fields(names)
	if !ok || len(actions) == 0 || len(actions) > 20 {
		return errors.New("Fail2ban SSHD 没有可核对的封禁动作")
	}
	for _, action := range actions {
		if !validFail2banJail.MatchString(action) {
			return errors.New("Fail2ban 封禁动作标识无效")
		}
		raw, err := s.Config.Run(ctx, "/usr/bin/fail2ban-client", "get", "sshd", "action", action, "port")
		if err == nil && intrusionActionCoversPorts(raw, ports) {
			return nil
		}
	}
	return errors.New("Fail2ban 实际封禁动作未覆盖全部 SSH 端口，请检查 Jail 动作配置")
}

func (s *Service) waitFail2ban(ctx context.Context) error {
	return s.waitFail2banReady(ctx, "status", "sshd")
}

func (s *Service) waitFail2banReady(ctx context.Context, args ...string) error {
	var last error
	for attempt := 0; attempt < 10; attempt++ {
		if _, last = s.Config.Run(ctx, "/usr/bin/fail2ban-client", args...); last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("Fail2ban 未在 5 秒内就绪: %w", last)
}

type intrusionServiceState struct{ active, enabled string }

func (s *Service) intrusionServiceState(ctx context.Context) (intrusionServiceState, error) {
	active, ae := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "fail2ban")
	enabled, ee := s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "fail2ban")
	state := intrusionServiceState{strings.TrimSpace(active), strings.TrimSpace(enabled)}
	if state.active != "active" && state.active != "inactive" || state.enabled != "enabled" && state.enabled != "disabled" || state.active == "active" && ae != nil || state.enabled == "enabled" && ee != nil {
		return state, errors.New("Fail2ban 服务状态不可安全恢复，请先核对服务状态")
	}
	return state, nil
}

func (s *Service) applyIntrusion(ctx context.Context, settings map[string]any, install bool, add func(string)) error {
	tx, lockErr := s.lockSecurityRecovery(true)
	if lockErr != nil {
		return lockErr
	}
	defer tx.close()
	if err := tx.admission(); err != nil {
		return err
	}
	old, oldErr := s.readSoftwareManifest("intrusion-prevention")
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return fmt.Errorf("防入侵安装记录不可读取，拒绝覆盖: %w", oldErr)
	}
	if install && oldErr == nil {
		return errors.New("SSH 防入侵已安装，请使用配置操作")
	}
	if !install && oldErr != nil {
		return errors.New("请先安装 SSH 防入侵")
	}
	ownedPath := ""
	if oldErr == nil {
		var err error
		ownedPath, err = s.registeredIntrusionPath(old)
		if err != nil {
			return err
		}
	}
	ports, err := s.intrusionSSHPorts(ctx)
	if err != nil {
		return err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/fail2ban-client", "--version"); err != nil {
		return errors.New("Debian Fail2ban 依赖不存在，请先修复面板基础依赖")
	}
	state, err := s.intrusionServiceState(ctx)
	if err != nil {
		return err
	}
	path := s.intrusionJailPath(intrusionJailFile)
	legacy := s.intrusionJailPath(intrusionLegacyJailFile)
	backups := []fileBackup{}
	for _, name := range []string{path, legacy, s.softwareManifestPath("intrusion-prevention")} {
		backup, err := backupFile(name)
		if err != nil {
			return err
		}
		backups = append(backups, backup)
	}
	for _, backup := range backups[:2] {
		if backup.existed && backup.path != ownedPath {
			return errors.New("检测到未登记的同名 Fail2ban 配置，拒绝覆盖或移除")
		}
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	manifest := softwareManifest{ID: "intrusion-prevention", Version: "1.1", Settings: settings, Previous: map[string]string{"jail_file": intrusionJailFile}, InstalledAt: core.Now()}
	if oldErr == nil {
		manifest.InstalledAt = old.InstalledAt
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	before, err := s.securityImages("intrusion-prevention")
	if err != nil {
		return err
	}
	after := []securityFileImage{securityTarget([]byte(renderIntrusion(settings, ports)), 0644), {}, securityTarget(manifestData, 0600)}
	action := "configure"
	if install {
		action = "install"
	}
	if err = tx.prepare("intrusion-prevention", action, before, after, nil, nil, state); err != nil {
		return err
	}
	err = atomicWrite(path, []byte(renderIntrusion(settings, ports)), 0644)
	if err == nil && ownedPath == legacy {
		err = s.removeSecurityFile(legacy)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err == nil {
		_, err = s.Config.Run(ctx, "/usr/bin/fail2ban-client", "-t")
	}
	if err == nil {
		_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", "fail2ban")
	}
	if err == nil {
		_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", "fail2ban")
	}
	if err == nil {
		err = s.waitFail2ban(ctx)
	}
	if err == nil {
		err = s.verifyIntrusionPorts(ctx, ports, path)
	}
	if err != nil {
		return tx.rollback(err)
	}
	if err = s.writeSoftwareManifest(manifest); err != nil {
		return tx.rollback(err)
	}
	if err = tx.save("committed"); err != nil {
		return tx.rollback(err)
	}
	add("读取 SSH 实际端口并写入 SSHD Jail：" + intrusionPortList(ports))
	add("通过配置、运行 Jail 与实际封禁动作端口核对")
	return nil
}

func (s *Service) uninstallIntrusion(ctx context.Context, add func(string)) error {
	tx, lockErr := s.lockSecurityRecovery(true)
	if lockErr != nil {
		return lockErr
	}
	defer tx.close()
	if err := tx.admission(); err != nil {
		return err
	}
	manifest, err := s.readSoftwareManifest("intrusion-prevention")
	if err != nil {
		return errors.New("SSH 防入侵安装记录不可读取")
	}
	path, err := s.registeredIntrusionPath(manifest)
	if err != nil {
		return err
	}
	state, err := s.intrusionServiceState(ctx)
	if err != nil {
		return err
	}
	backups := []fileBackup{}
	for _, name := range []string{path, s.softwareManifestPath("intrusion-prevention")} {
		backup, err := backupFile(name)
		if err != nil {
			return err
		}
		backups = append(backups, backup)
	}
	before, err := s.securityImages("intrusion-prevention")
	if err != nil {
		return err
	}
	if err = tx.prepare("intrusion-prevention", "uninstall", before, make([]securityFileImage, 3), nil, nil, state); err != nil {
		return err
	}
	if err = s.removeSecurityFile(path); err != nil {
		return tx.rollback(err)
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/fail2ban-client", "-t"); err == nil && state.active == "active" {
		_, err = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", "fail2ban")
		if err == nil {
			err = s.waitFail2banReady(ctx, "ping")
		}
	}
	if err == nil {
		err = s.removeSecurityFile(s.softwareManifestPath("intrusion-prevention"))
	}
	if err != nil {
		return tx.rollback(err)
	}
	if err = tx.save("committed"); err != nil {
		return tx.rollback(err)
	}
	add("移除面板管理的 SSHD Jail；保留 Debian Fail2ban 依赖及其他 Jail")
	return nil
}
