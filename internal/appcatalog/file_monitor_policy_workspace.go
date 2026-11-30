package appcatalog

import "errors"

const FileMonitorPolicyWorkspaceVersion = "1.4.2"
const FileMonitorPolicyWorkspaceFeature = "file-monitor-policy-workspace-v1"

func validateFileMonitorPolicyWorkspaceRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := m.ID == "file-monitor" && m.Version == FileMonitorPolicyWorkspaceVersion
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == FileMonitorPolicyWorkspaceFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "file-monitor" || m.Version != FileMonitorPolicyWorkspaceVersion ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "file-monitor" || m.Delivery.ManageRoute != "app-modules" ||
		m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/file-monitor" ||
		len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != FileMonitorPolicyWorkspaceFeature {
		return true, errors.New("文件监控 1.4.2 需要对应版本的策略操作处理器")
	}
	if available == nil || !available(FileMonitorPolicyWorkspaceFeature) {
		return true, errors.New("当前面板缺少文件监控按网站操作的页面，请先升级面板")
	}
	return true, nil
}
