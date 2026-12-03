//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"

	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
)

// The existing HTTP business actions use the same completed native install
// evidence. Generic lifecycle handlers keep their legacy-only record reader.
func (s *Service) moduleActionInstalled(ctx context.Context, id string) bool {
	if s.moduleInstalled(id) {
		return true
	}
	if id != "load-balance" || s.Config.SystemRoot != "/" || s.Config.SecurityDir != "/etc/panel/security-apps" {
		return false
	}
	installed, err := holdLoadBalanceStreamInstalledContext(ctx)
	if err != nil {
		return false
	}
	defer installed.close()
	return installed.current(ctx) == nil
}

// Native status uses the fixed host readers for the complete installation.
func (s *Service) loadBalanceStreamAppStatus(ctx context.Context) (core.SoftwareAppStatus, bool) {
	if s.Config.SystemRoot != "/" || s.Config.SecurityDir != "/etc/panel/security-apps" {
		return core.SoftwareAppStatus{}, false
	}
	module, err := s.moduleRecordDirectory("load-balance")
	if err != nil {
		return core.SoftwareAppStatus{}, false
	}
	defer module.Close()
	record, err := holdLoadBalanceStreamModuleAt(module.Root, module.current)
	if err != nil {
		return core.SoftwareAppStatus{}, false
	}
	defer record.close()
	if record.missing {
		return core.SoftwareAppStatus{}, false
	}
	manifest, err := decodeLoadBalanceStreamModule(record.raw)
	if err != nil || manifest["version"] != loadbalancestream.AppVersion {
		return core.SoftwareAppStatus{}, false
	}
	out := core.SoftwareAppStatus{ID: "load-balance", StateUnknown: true,
		Detail: "原生安装的完整回执或当前状态无法核对；未将版本号当作安装成功"}
	if ctx == nil || ctx.Err() != nil {
		return out, true
	}
	installed, err := holdLoadBalanceStreamInstalledContext(ctx)
	if err != nil {
		return out, true
	}
	defer installed.close()
	if !bytes.Equal(record.raw, installed.installed.raw) {
		return out, true
	}
	workspace, err := observeLoadBalanceStreamWorkspace(ctx)
	if err != nil || core.ValidateLoadBalanceStreamWorkspace(workspace) != nil || !workspace.Available ||
		installed.current(ctx) != nil || !record.current() {
		return out, true
	}
	out.StateUnknown, out.Installed, out.Enabled = false, true, true
	out.Version, out.InstallationID = loadbalancestream.AppVersion, installed.receipt.InstallationID
	out.Settings, _ = manifest["settings"].(map[string]any)
	out.Detail = workspace.Detail
	out.Healthy = streamWorkspaceAppHealthy(workspace)
	if _, err := os.Lstat(s.loadBalancePendingPath()); !errors.Is(err, os.ErrNotExist) {
		out.Healthy = false
		out.Detail = "存在待恢复 HTTP/HTTPS 入口事务；原生安装已核对，但未宣称全部入口配置生效"
	}
	return out, true
}

// Evaluate a validated workspace. A verified cold start with only removed
// entries is ready for configuration and has no listener to restore.
func streamWorkspaceAppHealthy(workspace core.LoadBalanceStreamWorkspace) bool {
	switch workspace.State {
	case "empty", "running", "stopped":
		return true
	case "cold-boot-ready":
		return !streamColdBootRequiresRestore(workspace.Entries)
	default:
		return false
	}
}
