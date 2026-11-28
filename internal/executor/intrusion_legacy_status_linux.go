//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"strings"
)

// Keep old1.0/1.1 observation available, under the same closed-record and named
// SH guard. It never certifies the new preservation contract or permits writes.
func (s *Service) intrusionCompatibleSoftwareStatus(ctx context.Context) core.SoftwareAppStatus {
	unknown := core.SoftwareAppStatus{ID: "intrusion-prevention", StateUnknown: true, Detail: "防入侵原事务或安装身份尚未完整核对"}
	lock, err := s.intrusionObservationLock()
	if err != nil {
		return unknown
	}
	if lock != nil {
		defer lock.Close()
	}
	if s.intrusionJournalRequireClosed() != nil {
		return unknown
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return unknown
	}
	defer root.Close()
	before, err := hardeningReadBackupLimit(root, "intrusion-prevention.json", s.softwareManifestPath("intrusion-prevention"), true, 16<<10)
	if err != nil {
		return unknown
	}
	if !before.existed {
		return s.intrusionSoftwareStatus(ctx)
	}
	var manifest softwareManifest
	if decodeIntrusionV2JSON(before.data, &manifest) != nil || manifest.ID != "intrusion-prevention" || !hardeningCanonicalTime(manifest.InstalledAt) {
		return unknown
	}
	if manifest.Version != "1.0" && manifest.Version != "1.1" {
		return s.intrusionSoftwareStatus(ctx)
	}
	if _, err = s.registeredIntrusionPath(manifest); err != nil {
		return unknown
	}
	out := s.intrusionLegacySoftwareStatus(ctx, manifest)
	after, err := hardeningReadBackupLimit(root, "intrusion-prevention.json", s.softwareManifestPath("intrusion-prevention"), true, 16<<10)
	if err != nil || !hardeningBackupSame(before, after) || s.intrusionObservationLockCurrent(lock) != nil || s.intrusionJournalRequireClosed() != nil {
		return unknown
	}
	if err = s.securityRecoveryPending(); err != nil {
		out.Healthy = false
		out.Detail = "安全软件恢复需要核对：" + err.Error()
	}
	return out
}

func (s *Service) intrusionLegacySoftwareStatus(ctx context.Context, manifest softwareManifest) core.SoftwareAppStatus {
	out := core.SoftwareAppStatus{ID: "intrusion-prevention", Installed: true, Version: manifest.Version, Settings: manifest.Settings}
	status, er := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "fail2ban")
	out.Enabled = er == nil && strings.TrimSpace(status) == "active"
	if !out.Enabled {
		out.Detail = "Fail2ban 服务未运行"
		return out
	}
	ports, er := s.intrusionSSHPorts(ctx)
	if er == nil {
		_, er = s.Config.Run(ctx, "/usr/bin/fail2ban-client", "status", "sshd")
	}
	if er == nil {
		var path string
		path, er = s.registeredIntrusionPath(manifest)
		if er == nil {
			er = s.verifyIntrusionPorts(ctx, ports, path)
		}
	}
	out.Healthy = er == nil
	if out.Healthy {
		out.Detail = "Fail2ban SSHD Jail 已启用，封禁端口与 SSH 配置一致：" + intrusionPortList(ports)
	} else {
		out.Detail = "SSH 封禁端口或 Jail 状态未通过核对，请检查后保存并应用"
	}
	return out
}
