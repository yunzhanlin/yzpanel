package appcatalog

import (
	"errors"
	"slices"
)

const FTPAccountWorkspaceVersion = "1.0.54-compat10"
const FTPAccountWorkspaceFeature = "pure-ftpd-account-workspace-v1"
const FTPTransferWorkspaceVersion = "1.0.54-compat11"
const FTPTransferWorkspaceFeature = "pure-ftpd-server-transfer-capability-v1"

func validateFTPAccountWorkspaceRequirement(m Manifest, available func(string) bool) (bool, error) {
	transferWorkspace := m.Version == FTPTransferWorkspaceVersion
	required := m.ID == "pure-ftpd" && (m.Version == FTPAccountWorkspaceVersion || transferWorkspace)
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == FTPAccountWorkspaceFeature || feature == FTPTransferWorkspaceFeature
	}
	if !required {
		return false, nil
	}
	features := []string{FTPTransferHistoryFeature, FTPConfinedBuildFeature, FTPAccountWorkspaceFeature}
	if transferWorkspace {
		features = append(features, FTPTransferWorkspaceFeature)
	}
	if m.ID != "pure-ftpd" || (m.Version != FTPAccountWorkspaceVersion && !transferWorkspace) ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "pure-ftpd" || m.Delivery.ManageRoute != "app-modules" ||
		m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/pure-ftpd" ||
		!slices.Equal(m.RequiredPanelFeatures, features) {
		return true, errors.New("Pure-FTPd 必须绑定该版本的完整传输日志、编译和账户操作处理器")
	}
	for _, feature := range features {
		if available == nil || !available(feature) {
			return true, errors.New("当前面板缺少此 Pure-FTPd 版本所需功能，请先升级面板")
		}
	}
	return true, nil
}
