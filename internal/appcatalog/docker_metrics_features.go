package appcatalog

import (
	"errors"
	"slices"
	"strings"
)

const DockerMetricsFeature = "docker-container-metrics-v1"
const DockerMetricsVersion = "1-compat2"
const DockerCurrentEngineFeature = "docker-engine-29101-v1"
const DockerCurrentEnginePackage = "29.10.1-compat1"
const DockerVolumeReferencesPackage = "29.10.1-compat2"
const DockerVolumeReferencesFeature = "docker-volume-references-v1"

func validateDockerMetricsRequirement(m Manifest, available func(string) bool) (bool, error) {
	current := m.ID == "docker-manager" && (m.Version == DockerCurrentEnginePackage ||
		m.Version == DockerVolumeReferencesPackage ||
		strings.HasPrefix(m.Version, DockerCurrentEnginePackage+"-") || strings.HasPrefix(m.Version, DockerCurrentEnginePackage+"+") ||
		strings.HasPrefix(m.Version, DockerVolumeReferencesPackage+"-") || strings.HasPrefix(m.Version, DockerVolumeReferencesPackage+"+"))
	current = current || slices.Contains(m.RequiredPanelFeatures, DockerCurrentEngineFeature) ||
		slices.Contains(m.RequiredPanelFeatures, DockerVolumeReferencesFeature)
	if current {
		required := []string{DockerMetricsFeature, DockerCurrentEngineFeature}
		switch m.Version {
		case DockerCurrentEnginePackage:
		case DockerVolumeReferencesPackage:
			required = append(required, DockerVolumeReferencesFeature)
		default:
			return true, errors.New("Docker 应用包版本不是当前面板支持的完整版本")
		}
		if m.ID != "docker-manager" || m.Delivery.Provider != "runtime" || m.Delivery.Target != "docker-auto" ||
			m.Delivery.ManageRoute != "docker" || !slices.Equal(m.RequiredPanelFeatures, required) {
			return true, errors.New("Docker 应用包须绑定固定引擎和对应版本的管理能力")
		}
		for _, feature := range required {
			if available == nil || !available(feature) {
				return true, errors.New("当前面板缺少 Docker 版本要求的管理处理器，请先升级面板")
			}
		}
		return true, nil
	}
	required := m.ID == "docker-manager" && (m.Version == DockerMetricsVersion ||
		strings.HasPrefix(m.Version, DockerMetricsVersion+"-") || strings.HasPrefix(m.Version, DockerMetricsVersion+"+"))
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == DockerMetricsFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "docker-manager" || m.Version != DockerMetricsVersion || m.Delivery.Provider != "runtime" ||
		m.Delivery.Target != "docker-auto" || m.Delivery.ManageRoute != "docker" || len(m.RequiredPanelFeatures) != 1 ||
		m.RequiredPanelFeatures[0] != DockerMetricsFeature {
		return true, errors.New("Docker 资源监控须绑定对应版本、运行时目标和面板处理器")
	}
	if available == nil || !available(DockerMetricsFeature) {
		return true, errors.New("当前面板缺少 Docker 资源监控处理器，请先升级面板")
	}
	return true, nil
}
