package appcatalog

import "errors"

const FTPTransferHistoryFeature = "pure-ftpd-transfer-history-v1"
const FTPTransferHistoryVersion = "1.0.54-compat7"
const FTPFileQuotaVersion = "1.0.54-compat8"
const FTPConfinedBuildVersion = "1.0.54-compat9"
const FTPConfinedBuildFeature = "pure-ftpd-confined-build-v1"

func FTPTransferHistorySupported(version string) bool {
	return version == FTPTransferHistoryVersion || version == FTPFileQuotaVersion || version == FTPConfinedBuildVersion || version == FTPAccountWorkspaceVersion || version == FTPTransferWorkspaceVersion
}

func validateFTPTransferHistoryRequirement(m Manifest, available func(string) bool) (bool, error) {
	if handled, err := validateFTPAccountWorkspaceRequirement(m, available); handled {
		return true, err
	}
	confined := m.Version == FTPConfinedBuildVersion && m.ID == "pure-ftpd"
	for _, feature := range m.RequiredPanelFeatures {
		confined = confined || feature == FTPConfinedBuildFeature
	}
	if confined {
		if m.ID != "pure-ftpd" || m.Version != FTPConfinedBuildVersion || m.Delivery.Provider != "panel-module" ||
			m.Delivery.Target != "pure-ftpd" || m.Delivery.ManageRoute != "app-modules" ||
			m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/pure-ftpd" ||
			len(m.RequiredPanelFeatures) != 2 || m.RequiredPanelFeatures[0] != FTPTransferHistoryFeature || m.RequiredPanelFeatures[1] != FTPConfinedBuildFeature {
			return true, errors.New("Pure-FTPd compat9 必须绑定传输日志与独立受限编译处理器")
		}
		if available == nil || !available(FTPTransferHistoryFeature) || !available(FTPConfinedBuildFeature) {
			return true, errors.New("当前面板缺少 Pure-FTPd 独立受限编译处理器，请先升级面板")
		}
		return true, nil
	}
	comparison, comparable := CompareVersions(m.Version, FTPTransferHistoryVersion)
	required := m.ID == "pure-ftpd" && comparable && comparison >= 0
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == FTPTransferHistoryFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "pure-ftpd" || !FTPTransferHistorySupported(m.Version) || m.Delivery.Provider != "panel-module" ||
		m.Delivery.Target != m.ID || m.Delivery.ManageRoute != "app-modules" || len(m.RequiredPanelFeatures) != 1 ||
		m.RequiredPanelFeatures[0] != FTPTransferHistoryFeature {
		return true, errors.New("Pure-FTPd 传输日志须绑定完整版本和独立处理器声明")
	}
	if available == nil || !available(FTPTransferHistoryFeature) {
		return true, errors.New("当前面板缺少 Pure-FTPd 传输日志处理器，请先升级面板")
	}
	return true, nil
}
