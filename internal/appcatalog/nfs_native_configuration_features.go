package appcatalog

import "errors"

const NFSNativeConfigurationFeature = "nfs-native-client-config-v1"

func validateNFSNativeConfigurationRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := false
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == NFSNativeConfigurationFeature
	}
	if !required {
		return false, nil
	}
	expected := []string{NFSSiteArchivePreflightFeature, NFSFixedServiceFeature, NFSNativeConfigurationFeature}
	if m.ID != "nfs-manager" || m.Version != NFSFixedServiceVersion || m.Delivery.Provider != "panel-module" || m.Delivery.Target != "nfs-manager" || m.Delivery.ManageRoute != "app-modules" || m.Health.Probe != "panel-api" || m.Health.Target != "/api/app-modules/nfs-manager" || len(m.RequiredPanelFeatures) != len(expected) {
		return true, errors.New("NFS 原生配置核对必须绑定固定完整1.3.3及网站归档、独立入口处理器")
	}
	for i, feature := range expected {
		if m.RequiredPanelFeatures[i] != feature || available == nil || !available(feature) {
			return true, errors.New("当前面板缺少 NFS 原生客户端配置与启动日志核对处理器，请先升级面板")
		}
	}
	return true, nil
}
