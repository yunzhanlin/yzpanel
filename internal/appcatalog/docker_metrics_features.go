package appcatalog

import (
	"errors"
	"strings"
)

const DockerMetricsFeature = "docker-container-metrics-v1"
const DockerMetricsVersion = "1-compat2"
const DockerCurrentEngineFeature = "docker-engine-29101-v1"
const DockerCurrentEnginePackage = "29.10.1-compat1"

func validateDockerMetricsRequirement(m Manifest, available func(string) bool) (bool, error) {
	current := m.ID == "docker-manager" && (m.Version == DockerCurrentEnginePackage ||
		strings.HasPrefix(m.Version, DockerCurrentEnginePackage+"-") || strings.HasPrefix(m.Version, DockerCurrentEnginePackage+"+"))
	for _, feature := range m.RequiredPanelFeatures {
		current = current || feature == DockerCurrentEngineFeature
	}
	if current {
		if m.ID != "docker-manager" || m.Version != DockerCurrentEnginePackage || m.Delivery.Provider != "runtime" ||
			m.Delivery.Target != "docker-auto" || m.Delivery.ManageRoute != "docker" || len(m.RequiredPanelFeatures) != 2 ||
			m.RequiredPanelFeatures[0] != DockerMetricsFeature || m.RequiredPanelFeatures[1] != DockerCurrentEngineFeature {
			return true, errors.New("Docker 29.10.1 应用包须同时绑定观察处理器与已审核的固定引擎")
		}
		if available == nil || !available(DockerMetricsFeature) || !available(DockerCurrentEngineFeature) {
			return true, errors.New("当前面板缺少 Docker 29.10.1 固定引擎处理器，请先升级面板")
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
