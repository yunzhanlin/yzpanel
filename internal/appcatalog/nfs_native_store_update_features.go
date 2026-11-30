package appcatalog

import (
	"errors"
	"slices"
)

const NFSNativeStoreUpdateVersion = "1.3.4"
const NFSNativeStoreUpdateFeature = "nfs-native-store-update-v1"

func validateNFSNativeStoreUpdateRequirement(m Manifest, available func(string) bool) (bool, error) {
	if !(m.ID == "nfs-manager" && m.Version == NFSNativeStoreUpdateVersion) &&
		!slices.Contains(m.RequiredPanelFeatures, NFSNativeStoreUpdateFeature) {
		return false, nil
	}
	capabilities := []string{
		NFSSiteArchivePreflightFeature,
		NFSFixedServiceFeature,
		NFSNativeConfigurationFeature,
		NFSNativeStoreUpdateFeature,
	}
	if m.ID != "nfs-manager" || m.Version != NFSNativeStoreUpdateVersion ||
		m.Delivery.Provider != "panel-module" || m.Delivery.Target != "nfs-manager" ||
		m.Delivery.ManageRoute != "app-modules" || m.Health.Probe != "panel-api" ||
		m.Health.Target != "/api/app-modules/nfs-manager" || !slices.Equal(m.RequiredPanelFeatures, capabilities) {
		return true, errors.New("NFS 1.3.4 应用包身份或必需能力不完整")
	}
	for _, capability := range capabilities {
		if available == nil || !available(capability) {
			return true, errors.New("当前面板缺少 NFS 商店更新事务支持，请先升级面板")
		}
	}
	return true, nil
}
