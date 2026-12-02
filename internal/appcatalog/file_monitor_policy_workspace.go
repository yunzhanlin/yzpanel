package appcatalog

import "errors"

const FileMonitorPolicyWorkspaceVersion = "1.4.2"
const FileMonitorPolicyWorkspaceFeature = "file-monitor-policy-workspace-v1"
const FileMonitorSnapshotVersion = "1.4.3"
const FileMonitorSnapshotFeature = "file-monitor-event-snapshot-v1"

func validateFileMonitorPolicyWorkspaceRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := m.ID == "file-monitor" && (m.Version == FileMonitorPolicyWorkspaceVersion || m.Version == FileMonitorSnapshotVersion)
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == FileMonitorPolicyWorkspaceFeature || feature == FileMonitorSnapshotFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "file-monitor" || m.Version != FileMonitorPolicyWorkspaceVersion && m.Version != FileMonitorSnapshotVersion ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "file-monitor" || m.Delivery.ManageRoute != "app-modules" ||
		m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/file-monitor" {
		return true, errors.New("文件监控需要对应版本的策略操作处理器")
	}
	features := m.RequiredPanelFeatures
	if m.Version == FileMonitorSnapshotVersion {
		if len(features) != 2 || features[0] != FileMonitorPolicyWorkspaceFeature || features[1] != FileMonitorSnapshotFeature {
			return true, errors.New("文件监控 1.4.3 需要事件快照和原有策略操作处理器")
		}
	} else if len(features) != 1 || features[0] != FileMonitorPolicyWorkspaceFeature {
		return true, errors.New("文件监控 1.4.2 需要对应版本的策略操作处理器")
	}
	for _, feature := range features {
		if available == nil || !available(feature) {
			return true, errors.New("当前面板缺少文件监控版本要求的处理器，请先升级面板")
		}
	}
	return true, nil
}
