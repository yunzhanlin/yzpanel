package appcatalog

import (
	"errors"
	"slices"
)

const FileMonitorPolicyWorkspaceVersion = "1.4.2"
const FileMonitorPolicyWorkspaceFeature = "file-monitor-policy-workspace-v1"
const FileMonitorSnapshotVersion = "1.4.3"
const FileMonitorSnapshotFeature = "file-monitor-event-snapshot-v1"
const FileMonitorPolicyPageVersion = "1.4.4"
const FileMonitorPolicyPageFeature = "file-monitor-policy-pagination-v1"
const FileMonitorRestoreVersion = "1.4.5"
const FileMonitorRestoreFeature = "file-monitor-baseline-restore-v1"
const FileMonitorUndoVersion = "1.4.6"
const FileMonitorUndoFeature = "file-monitor-restore-undo-v1"

func FileMonitorRestoreSupported(version string) bool {
	return version == FileMonitorRestoreVersion || version == FileMonitorUndoVersion
}

func validateFileMonitorPolicyWorkspaceRequirement(m Manifest, available func(string) bool) (bool, error) {
	var required []string
	if m.ID == "file-monitor" {
		switch m.Version {
		case FileMonitorPolicyWorkspaceVersion:
			required = []string{FileMonitorPolicyWorkspaceFeature}
		case FileMonitorSnapshotVersion:
			required = []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature}
		case FileMonitorUndoVersion:
			required = []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature, FileMonitorPolicyPageFeature, FileMonitorRestoreFeature, FileMonitorUndoFeature}
		case FileMonitorRestoreVersion:
			required = []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature, FileMonitorPolicyPageFeature, FileMonitorRestoreFeature}
		case FileMonitorPolicyPageVersion:
			required = []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature, FileMonitorPolicyPageFeature}
		}
	}
	if len(required) == 0 && !slices.Contains(m.RequiredPanelFeatures, FileMonitorPolicyWorkspaceFeature) &&
		!slices.Contains(m.RequiredPanelFeatures, FileMonitorSnapshotFeature) && !slices.Contains(m.RequiredPanelFeatures, FileMonitorPolicyPageFeature) && !slices.Contains(m.RequiredPanelFeatures, FileMonitorRestoreFeature) && !slices.Contains(m.RequiredPanelFeatures, FileMonitorUndoFeature) {
		return false, nil
	}
	if len(required) == 0 || m.Delivery.Provider != "panel-module" || m.Delivery.Target != "file-monitor" ||
		m.Delivery.ManageRoute != "app-modules" || m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/file-monitor" {
		return true, errors.New("文件监控需要对应版本的策略操作处理器")
	}
	if !slices.Equal(m.RequiredPanelFeatures, required) {
		return true, errors.New("文件监控签名包缺少该版本的完整处理器要求")
	}
	for _, feature := range required {
		if available == nil || !available(feature) {
			return true, errors.New("当前面板缺少文件监控版本要求的处理器，请先升级面板")
		}
	}
	return true, nil
}
