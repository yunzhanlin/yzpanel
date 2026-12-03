package appcatalog

import "errors"

const NFSFixedServiceVersion = "1.3.3"
const NFSFixedServiceFeature = "nfs-fixed-service-entry-v1"

func validateNFSFixedServiceRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := m.ID == "nfs-manager" && m.Version == NFSFixedServiceVersion
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == NFSFixedServiceFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "nfs-manager" || m.Version != NFSFixedServiceVersion ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "nfs-manager" || m.Delivery.ManageRoute != "app-modules" ||
		m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/nfs-manager" ||
		len(m.RequiredPanelFeatures) != 2 || m.RequiredPanelFeatures[0] != NFSSiteArchivePreflightFeature || m.RequiredPanelFeatures[1] != NFSFixedServiceFeature {
		return true, errors.New("NFS 1.3.3 必须绑定网站归档保护和独立服务入口处理器")
	}
	if available == nil || !available(NFSSiteArchivePreflightFeature) || !available(NFSFixedServiceFeature) {
		return true, errors.New("当前面板缺少 NFS 独立服务入口处理器，请先升级面板")
	}
	return true, nil
}
