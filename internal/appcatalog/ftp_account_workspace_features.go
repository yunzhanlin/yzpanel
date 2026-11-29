package appcatalog

import "errors"

const FTPAccountWorkspaceVersion = "1.0.54-compat10"
const FTPAccountWorkspaceFeature = "pure-ftpd-account-workspace-v1"

func validateFTPAccountWorkspaceRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := m.ID == "pure-ftpd" && m.Version == FTPAccountWorkspaceVersion
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == FTPAccountWorkspaceFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "pure-ftpd" || m.Version != FTPAccountWorkspaceVersion ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "pure-ftpd" || m.Delivery.ManageRoute != "app-modules" ||
		m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/pure-ftpd" ||
		len(m.RequiredPanelFeatures) != 3 || m.RequiredPanelFeatures[0] != FTPTransferHistoryFeature ||
		m.RequiredPanelFeatures[1] != FTPConfinedBuildFeature || m.RequiredPanelFeatures[2] != FTPAccountWorkspaceFeature {
		return true, errors.New("Pure-FTPd compat10 必须绑定传输日志、受限编译和账户操作页面处理器")
	}
	if available == nil || !available(FTPTransferHistoryFeature) || !available(FTPConfinedBuildFeature) || !available(FTPAccountWorkspaceFeature) {
		return true, errors.New("当前面板缺少 Pure-FTPd 账户操作页面修复，请先升级面板")
	}
	return true, nil
}
