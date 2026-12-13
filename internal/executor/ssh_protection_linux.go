//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/sshconfig"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const sshBaseJail = "/etc/fail2ban/jail.d/panel-sshd.local"

type sshProtection struct {
	Firewall       core.FirewallConfig `json:"firewall"`
	FirewallActive bool                `json:"firewall_active"`
	JailKind       string              `json:"jail_kind,omitempty"`
	JailSettings   map[string]int      `json:"jail_settings,omitempty"`
	JailActive     bool                `json:"jail_active"`
	ManifestSHA    string              `json:"manifest_sha256,omitempty"`
	ProfileSHA     string              `json:"profile_sha256"`
	Files          []sshChangeFile     `json:"files"`
	Bans           []sshBanWitness     `json:"bans,omitempty"`
}

func sshPendingPorts(r sshChangeReceipt) []int {
	v := uniquePorts(append(slices.Clone(r.Original.Ports), r.Desired.Ports...))
	slices.Sort(v)
	return v
}

func (t *sshChangeTransaction) requireSSHProtectionService(ctx context.Context) error {
	if t.receipt.Protection == nil {
		return nil
	}
	profile, err := t.s.sshServiceProfile(ctx, true)
	if err != nil || profile != t.receipt.Protection.ProfileSHA {
		return errors.New("SSH 启动状态发生变化，拒绝继续应用")
	}
	return nil
}

func sshJailData(p *sshProtection, ports []int) ([]byte, error) {
	switch p.JailKind {
	case "base":
		return []byte("[sshd]\nbackend = systemd\nport = " + intrusionPortList(ports) + "\n"), nil
	case "app":
		settings := map[string]any{}
		if len(p.JailSettings) != 3 {
			return nil, errors.New("防入侵设置数量无效")
		}
		for _, key := range []string{"max_retry", "find_time_minutes", "ban_time_minutes"} {
			n := p.JailSettings[key]
			if n < 1 || n > 525600 {
				return nil, errors.New("防入侵设置无效")
			}
			settings[key] = n
		}
		return []byte(renderIntrusion(settings, ports)), nil
	default:
		return nil, errors.New("Fail2ban 受管配置类型无效")
	}
}

func validateSSHProtection(r sshChangeReceipt) error {
	p := r.Protection
	if p == nil {
		return nil
	}
	if err := validateSSHFirewall(p.Firewall); err != nil {
		return err
	}
	if len(p.ProfileSHA) != 64 || len(p.Files) < 1 || len(p.Files) > 2 || p.Files[0].Before.Name != firewallConfigPath || p.JailKind == "" && (len(p.Files) != 1 || p.JailActive) || p.JailKind != "" && len(p.Files) != 2 || len(p.Bans) > 500 {
		return errors.New("SSH 联合防护记录无效")
	}
	for i, file := range p.Files {
		for _, image := range []sshconfig.File{file.Before, file.Pending, file.Final} {
			var meta sshFileIdentity
			if err := decodeSSHChange([]byte(image.Identity), &meta); err != nil || image.Name != file.Before.Name || meta.UID != 0 || meta.Mode&unix.S_IFMT != unix.S_IFREG || meta.Mode&0o022 != 0 || meta.Links != 1 || meta.Inode == 0 || meta.Size != int64(len(image.Data)) || len(image.Data) > 64*1024 {
				return errors.New("SSH 防护文件身份无效")
			}
		}
		var before, pending, final []byte
		if i == 0 {
			a, e := renderFirewall(p.Firewall, "panel", r.Original.Ports...)
			if e != nil {
				return e
			}
			b, e := renderFirewall(p.Firewall, "panel", sshPendingPorts(r)...)
			if e != nil {
				return e
			}
			c, e := renderFirewall(p.Firewall, "panel", r.Desired.Ports...)
			if e != nil {
				return e
			}
			before, pending, final = []byte(a), []byte(b), []byte(c)
		} else {
			if file.Before.Name != sshBaseJail && file.Before.Name != "/etc/fail2ban/jail.d/"+intrusionJailFile && file.Before.Name != "/etc/fail2ban/jail.d/"+intrusionLegacyJailFile {
				return errors.New("SSH 防护配置路径越界")
			}
			var err error
			before, err = sshJailData(p, r.Original.Ports)
			if err != nil {
				return err
			}
			pending, err = sshJailData(p, sshPendingPorts(r))
			if err != nil {
				return err
			}
			final, err = sshJailData(p, r.Desired.Ports)
			if err != nil {
				return err
			}
		}
		if !bytes.Equal(file.Before.Data, before) || !bytes.Equal(file.Pending.Data, pending) || !bytes.Equal(file.Final.Data, final) {
			return errors.New("SSH 防护内容与受管策略不一致")
		}
	}
	seen := map[string]bool{}
	for _, ban := range p.Bans {
		if _, err := parseSingleSSHBanWitness(ban); err != nil || seen[ban.IP] {
			return errors.New("SSH 封禁见证无效")
		}
		seen[ban.IP] = true
	}
	return nil
}

func (s *Service) sshServiceProfile(ctx context.Context, requireActive bool) (string, error) {
	out, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "ssh.service", "-p", "ExecStart", "-p", "ActiveState", "-p", "DropInPaths", "-p", "MainPID")
	if err != nil {
		return "", errors.New("SSH 启动方式不可核对")
	}
	properties := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			properties[key] = value
		}
	}
	if requireActive && properties["ActiveState"] != "active" || properties["DropInPaths"] != "" || strings.Count(properties["ExecStart"], "argv[]=") != 1 || !strings.Contains(properties["ExecStart"], "path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ;") {
		return "", errors.New("当前 SSH 启动参数暂不支持面板修改，请保留现有配置")
	}
	if properties["ActiveState"] == "active" {
		pid, err := strconv.Atoi(properties["MainPID"])
		if err != nil || pid <= 1 || pid > 1<<30 {
			return "", errors.New("SSH 主进程无法核对")
		}
		name := s.systemPath("/proc/" + strconv.Itoa(pid))
		var st unix.Stat_t
		if unix.Stat(name, &st) != nil || st.Uid != 0 {
			return "", errors.New("SSH 主进程归属无效")
		}
		raw, err := os.ReadFile(filepath.Join(name, "cmdline"))
		if err != nil || len(raw) > 8192 || !bytes.HasPrefix(raw, []byte("sshd: /usr/sbin/sshd -D [listener] ")) {
			return "", errors.New("SSH 实际进程带有额外参数，拒绝修改")
		}
	}
	socket, e := s.Config.Inspect(ctx, "/usr/bin/systemctl", "is-active", "ssh.socket")
	if strings.TrimSpace(socket) != "inactive" && strings.TrimSpace(socket) != "failed" && strings.TrimSpace(socket) != "unknown" || e == nil && strings.TrimSpace(socket) == "active" {
		return "", errors.New("套接字接管的 SSH 暂需独立适配")
	}
	file, err := sshConfigurationLoader(s.Config.SystemRoot).Read("/etc/default/ssh")
	if err != nil {
		return "", errors.New("SSH 默认参数文件不可安全读取")
	}
	for _, line := range strings.Split(string(file.Data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "SSHD_OPTS" {
			continue
		}
		value = strings.TrimSpace(value)
		if value != "" && value != "\"\"" && value != "''" {
			return "", errors.New("SSH 存在额外命令行参数，拒绝覆盖配置")
		}
	}
	return core.Hash("default-sshd-service-v1\n" + file.Identity + "\n" + string(file.Data)), nil
}

func (s *Service) inspectSSHProtection(ctx context.Context, v core.FirewallConfig, ports []int) (*sshProtection, error) {
	profile, err := s.sshServiceProfile(ctx, true)
	if err != nil {
		return nil, err
	}
	p := &sshProtection{Firewall: v, ProfileSHA: profile}
	loader := sshConfigurationLoader(s.Config.SystemRoot)
	file, err := loader.Read(firewallConfigPath)
	if err != nil {
		return nil, err
	}
	want, err := renderFirewall(v, "panel", ports...)
	if err != nil {
		return nil, err
	}
	if err := validateSSHFirewall(v); err != nil {
		return nil, err
	}
	if string(file.Data) != want {
		return nil, errors.New("防火墙文件与面板记录不一致，请先核对现有规则")
	}
	actual, active, err := s.readSSHFirewall(ctx)
	if err != nil {
		return nil, err
	}
	p.FirewallActive = active
	if active {
		expected, err := expectedSSHFirewall(v, ports)
		if err != nil || actual != expected {
			return nil, errors.New("防火墙运行规则与面板记录不一致，保留外部修改")
		}
	} else if v.Enabled {
		return nil, errors.New("面板防火墙已启用但运行规则缺失")
	}
	p.Files = []sshChangeFile{{Before: file}}
	manifestName := "/etc/panel/security-apps/intrusion-prevention.json"
	manifestImage, e := loader.Read(manifestName)
	var jailName string
	if e == nil {
		var manifest softwareManifest
		if json.Unmarshal(manifestImage.Data, &manifest) != nil || manifest.ID != "intrusion-prevention" || manifest.Version != "1.1" {
			return nil, errors.New("防入侵安装记录需先升级或修复")
		}
		name := manifest.Previous["jail_file"]
		if name != intrusionJailFile && name != intrusionLegacyJailFile {
			return nil, errors.New("防入侵配置归属不可核对")
		}
		jailName = "/etc/fail2ban/jail.d/" + name
		p.JailKind = "app"
		p.JailSettings = map[string]int{}
		for _, key := range []string{"max_retry", "find_time_minutes", "ban_time_minutes"} {
			p.JailSettings[key] = softwareInt(manifest.Settings, key)
		}
		p.ManifestSHA = core.Hash(string(manifestImage.Data))
	} else if errors.Is(e, os.ErrNotExist) {
		jailName = sshBaseJail
		p.JailKind = "base"
	} else {
		return nil, e
	}
	jail, e := loader.Read(jailName)
	state, se := s.Config.Inspect(ctx, "/usr/bin/systemctl", "is-active", "fail2ban")
	if strings.TrimSpace(state) == "active" && se == nil {
		p.JailActive = true
	} else if strings.TrimSpace(state) != "inactive" && strings.TrimSpace(state) != "failed" && strings.TrimSpace(state) != "unknown" {
		return nil, errors.New("Fail2ban 服务状态不可核对")
	}
	if errors.Is(e, os.ErrNotExist) && !p.JailActive && p.JailKind == "base" {
		p.JailKind = ""
		return p, nil
	}
	if e != nil {
		return nil, e
	}
	data, err := sshJailData(p, ports)
	if err != nil || !bytes.Equal(jail.Data, data) {
		return nil, errors.New("Fail2ban 配置偏离受管模板，请先核对")
	}
	p.Files = append(p.Files, sshChangeFile{Before: jail})
	if _, err := s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "-t"); err != nil {
		return nil, errors.New("Fail2ban 现有配置未通过校验")
	}
	if p.JailActive {
		env, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--property=Environment", "--value")
		if err != nil || strings.Contains(env, "TZ=") {
			return nil, errors.New("Fail2ban 时区配置需要独立核对")
		}
		if err := s.verifySSHJailPorts(ctx, ports); err != nil {
			return nil, err
		}
		p.Bans, err = s.sshBanWitnesses(ctx)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (s *Service) stageSSHProtection(stage *os.Root, r sshChangeReceipt, p *sshProtection) (*sshProtection, error) {
	if p == nil {
		return nil, nil
	}
	copy := *p
	copy.Files = make([]sshChangeFile, 0, len(p.Files))
	for i, file := range p.Files {
		var pending, final []byte
		if i == 0 {
			a, err := renderFirewall(p.Firewall, "panel", sshPendingPorts(r)...)
			if err != nil {
				return nil, err
			}
			b, err := renderFirewall(p.Firewall, "panel", r.Desired.Ports...)
			if err != nil {
				return nil, err
			}
			pending, final = []byte(a), []byte(b)
		} else {
			var err error
			pending, err = sshJailData(p, sshPendingPorts(r))
			if err != nil {
				return nil, err
			}
			final, err = sshJailData(p, r.Desired.Ports)
			if err != nil {
				return nil, err
			}
		}
		index := len(r.Files) + i
		a, err := s.stageSSHFile(stage, index, false, file.Before, pending)
		if err != nil {
			return nil, err
		}
		b, err := s.stageSSHFile(stage, index, true, file.Before, final)
		if err != nil {
			return nil, err
		}
		copy.Files = append(copy.Files, sshChangeFile{Before: file.Before, Pending: a, Final: b})
	}
	return &copy, nil
}

func (t *sshChangeTransaction) verifySSHProtection(ctx context.Context, bootRecovery bool) error {
	p := t.receipt.Protection
	if p == nil {
		return nil
	}
	profile, err := t.s.sshServiceProfile(ctx, false)
	if !bootRecovery && (err != nil || profile != p.ProfileSHA) {
		return errors.New("SSH 启动配置在变更期间发生变化")
	}
	for _, file := range p.Files {
		actual, err := t.image(file.Before.Name)
		if err != nil || !sameSSHChangeFile(actual, file.Before) && !sameSSHChangeFile(actual, file.Pending) && !sameSSHChangeFile(actual, file.Final) {
			return errors.New("SSH 防护配置被外部修改，保留现场")
		}
	}
	if p.ManifestSHA != "" {
		image, err := sshConfigurationLoader(t.s.Config.SystemRoot).Read("/etc/panel/security-apps/intrusion-prevention.json")
		if err != nil || core.Hash(string(image.Data)) != p.ManifestSHA {
			return errors.New("防入侵安装记录在SSH变更期间变化")
		}
	}
	actual, active, err := t.s.readSSHFirewall(ctx)
	if err != nil {
		return err
	}
	if !active && bootRecovery {
		return nil
	}
	if active != p.FirewallActive {
		return errors.New("SSH 变更期间防火墙运行状态被外部改变")
	}
	if active {
		matched := false
		for _, ports := range [][]int{t.receipt.Original.Ports, sshPendingPorts(t.receipt), t.receipt.Desired.Ports} {
			expected, err := expectedSSHFirewall(p.Firewall, ports)
			if err != nil {
				return err
			}
			matched = matched || actual == expected
		}
		if !matched {
			return errors.New("SSH 变更期间存在外部防火墙规则，保留现场")
		}
	}
	return nil
}

func (t *sshChangeTransaction) exchangeSSHProtection(stage *os.Root, target string) error {
	p := t.receipt.Protection
	if p == nil {
		return nil
	}
	for i, file := range p.Files {
		actual, err := t.image(file.Before.Name)
		if err != nil {
			return err
		}
		index := len(t.receipt.Files) + i
		switch target {
		case "pending":
			if err := t.exchange(stage, index, false, file.Before, file.Pending); err != nil {
				return err
			}
		case "final":
			if err := t.exchange(stage, index, true, file.Pending, file.Final); err != nil {
				return err
			}
		case "before":
			if sameSSHChangeFile(actual, file.Before) {
				continue
			}
			if !sameSSHChangeFile(actual, file.Pending) && !sameSSHChangeFile(actual, file.Final) {
				return errors.New("防护文件存在外部修改")
			}
			if err := t.exchange(stage, index, false, actual, file.Before); err != nil {
				return err
			}
		default:
			return errors.New("SSH 防护目标无效")
		}
	}
	return nil
}

func (t *sshChangeTransaction) reloadSSHProtection(ctx context.Context, ports []int, bootRecovery bool) error {
	p := t.receipt.Protection
	if p == nil {
		return nil
	}
	if p.FirewallActive {
		_, active, err := t.s.readSSHFirewall(ctx)
		if err != nil {
			return err
		}
		if active || !bootRecovery {
			text, err := renderFirewall(p.Firewall, "panel", ports...)
			if err != nil {
				return err
			}
			if err := t.s.loadSSHFirewall(ctx, text); err != nil {
				return err
			}
			actual, active, err := t.s.readSSHFirewall(ctx)
			want, e := expectedSSHFirewall(p.Firewall, ports)
			if err != nil || e != nil || !active || actual != want {
				return errors.New("SSH 防火墙实际加载结果不一致")
			}
		}
	}
	if !p.JailActive {
		return nil
	}
	state, err := t.s.Config.Inspect(ctx, "/usr/bin/systemctl", "is-active", "fail2ban")
	if strings.TrimSpace(state) != "active" || err != nil {
		if bootRecovery {
			return nil
		}
		return errors.New("Fail2ban 服务运行状态发生变化")
	}
	before, err := t.s.sshBanWitnesses(ctx)
	if err != nil {
		return err
	}
	if err := t.s.verifySSHBans(ctx, p.Bans); err != nil {
		return err
	}
	p.Bans = before
	if err := t.save(t.receipt.Phase); err != nil {
		return err
	}
	if _, err := t.s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "-t"); err != nil {
		return errors.New("Fail2ban 候选配置校验失败")
	}
	if _, err := t.s.Config.Inspect(ctx, "/usr/bin/fail2ban-client", "reload", "--restart", "sshd"); err != nil {
		return errors.New("Fail2ban SSHD Jail 重载失败")
	}
	if err := t.s.waitFail2ban(ctx); err != nil {
		return err
	}
	if err := t.s.verifySSHJailPorts(ctx, ports); err != nil {
		return err
	}
	return t.s.verifySSHBans(ctx, before)
}

func (s *Service) loadSSHFirewall(ctx context.Context, text string) error {
	dir := filepath.Join(s.Config.StateDir, "ssh-nft-runtime")
	r, err := s.securityParent(dir, true, 0o700)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := archivePrivateDirectory(dir); err != nil {
		return err
	}
	return nftLoadDirectory(ctx, s.Config.Run, text, dir)
}

func (s *Service) sshFirewallLock() (*os.File, error) {
	path := filepath.Join(s.Config.StateDir, "firewall-changes")
	root, err := s.securityParent(path, true, 0o700)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := archivePrivateDirectory(path); err != nil {
		return nil, err
	}
	f, err := openSecurityLeaf(root, ".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = securityEntry(info, false, true)
	}
	if err == nil {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (s *Service) prepareCoordinatedSSHChange(ctx context.Context, id, actor string, desired sshconfig.Settings, revision string, fw core.FirewallConfig) (sshChangeReceipt, error) {
	var empty sshChangeReceipt
	desired, err := sshconfig.Normalize(desired)
	if err != nil {
		return empty, err
	}
	maintenance, err := s.controlMaintenanceLease()
	if err != nil {
		return empty, err
	}
	defer maintenance.Close()
	if err = s.controlMaintenanceAdmission("", ""); err != nil {
		return empty, err
	}
	lock, err := s.sshFirewallLock()
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	if err = s.networkPortGuard(desired.Ports...); err != nil {
		return empty, err
	}
	security, err := s.lockSecurityRecovery(true)
	if err != nil {
		return empty, err
	}
	defer security.close()
	if root, e := s.sshChangeRoot(false); e == nil {
		tx := &sshChangeTransaction{s: s, root: root}
		current, e := tx.read("current.json")
		if e == nil && current.ID != id {
			current, e = tx.read(id + ".json")
		}
		root.Close()
		if e == nil && current.ID == id {
			if current.RequestSHA != sshChangeRequestSHA(actor, revision, desired) {
				return empty, errors.New("同一SSH变更不可重新绑定")
			}
			return current, nil
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return empty, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	// Publication under both existing mutation locks closes the admission race.
	if err := security.admission(); err != nil {
		return empty, err
	}
	paths, err := filepath.Glob(filepath.Join(s.Config.StateDir, "firewall-changes", "*.json"))
	if err != nil || len(paths) > 1000 {
		return empty, errors.New("防火墙确认记录目录超过完整核对范围")
	}
	guardRoot, err := os.OpenRoot(filepath.Join(s.Config.StateDir, "firewall-changes"))
	if err != nil {
		return empty, err
	}
	defer guardRoot.Close()
	for _, path := range paths {
		name := filepath.Base(path)
		id := strings.TrimSuffix(name, ".json")
		if !core.ValidID(id) {
			return empty, errors.New("防火墙确认记录标识无效")
		}
		file, err := openSecurityLeaf(guardRoot, name, os.O_RDONLY, 0)
		if err != nil {
			return empty, errors.New("防火墙确认记录不可安全读取")
		}
		info, err := file.Stat()
		if err != nil || securityEntry(info, false, true) != nil || info.Size() > 128*1024 {
			file.Close()
			return empty, errors.New("防火墙确认记录归属或大小无效")
		}
		raw, err := io.ReadAll(io.LimitReader(file, 128*1024+1))
		file.Close()
		var pending firewallGuard
		if err != nil || len(raw) > 128*1024 || decodeSSHChange(raw, &pending) != nil || pending.ChangeID != id || pending.State != "pending" && pending.State != "committed" && pending.State != "rolled_back" {
			return empty, errors.New("防火墙确认记录不可核对")
		}
		if pending.State == "pending" {
			return empty, errors.New("请先确认或恢复现有防火墙变更")
		}
	}
	status, err := s.sshStatus(ctx)
	if err != nil {
		return empty, err
	}
	original, err := sshconfig.Normalize(sshconfig.Settings{Ports: status.Ports, PasswordAuthentication: status.PasswordAuthentication, PermitRootLogin: status.PermitRootLogin, PubkeyAuthentication: status.PubkeyAuthentication, MaxAuthTries: status.MaxAuthTries})
	if err != nil {
		return empty, err
	}
	if err := s.verifyIntrusionSSHListeners(ctx, original.Ports); err != nil {
		return empty, err
	}
	protection, err := s.inspectSSHProtection(ctx, fw, original.Ports)
	if err != nil {
		return empty, err
	}
	return s.prepareSSHChangeWithProtection(id, actor, desired, original, revision, protection)
}
