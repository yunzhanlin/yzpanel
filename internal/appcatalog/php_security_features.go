package appcatalog

import (
	"errors"
	"fmt"
	"strings"
)

const PHPSecurity20261119Feature = "php-security-20261119-v1"
const PHPSecurity20261021Feature = "php-security-20261021-v1"
const PHPBoundedNativeBuildFeature = "php-bounded-native-build-v1"

// These capabilities are deliberately not advertised by panelFeatureAvailable
// until complete native PHP installation and recovery acceptance is finished.
// Recognizing the exact manifest contract must not authorize its installation.
func phpSecurityBinding(id string) (string, bool) {
	switch id {
	case "php-82":
		return "8.2.35", true
	case "php-83":
		return "8.3.36", true
	case "php-84":
		return "8.4.27", true
	case "php-85":
		return "8.5.12", true
	}
	return "", false
}

// Only this exact package revision can request the November source handler.
// Keep recognizing the October packages independently for historical receipts.
func validatePHPSecurityNovember(m Manifest, available func(string) bool) (bool, error) {
	versions := map[string]string{"php-82": "8.2.36", "php-83": "8.3.37", "php-84": "8.4.28", "php-85": "8.5.13"}
	version := versions[m.ID]
	base, _, _ := strings.Cut(m.Version, "-")
	hasFeature := false
	for _, feature := range m.RequiredPanelFeatures {
		hasFeature = hasFeature || feature == PHPSecurity20261119Feature
	}
	targetScoped := false
	for _, known := range versions {
		targetScoped = targetScoped || m.Delivery.Target == "php-"+known
	}
	if !hasFeature && !targetScoped && (version == "" || base != version) {
		return false, nil
	}
	if version == "" || m.Version != version+"-compat1" || m.Delivery.Provider != "runtime" ||
		m.Delivery.Target != "php-"+version || m.Delivery.ManageRoute != "runtimes" ||
		len(m.RequiredPanelFeatures) != 1 || !hasFeature {
		return true, errors.New("PHP 11 月安全更新须绑定精确包版本、官方运行时和对应面板处理器")
	}
	if available == nil || !available(PHPSecurity20261119Feature) {
		return true, fmt.Errorf("面板处理器不支持 %s；请先升级面板，未安装或更新应用", PHPSecurity20261119Feature)
	}
	return true, nil
}

func validatePHPSecurityRequirement(m Manifest, available func(string) bool) (bool, error) {
	if matched, err := validatePHPSecurityNovember(m, available); matched {
		return true, err
	}
	has := false
	for _, feature := range m.RequiredPanelFeatures {
		has = has || feature == PHPSecurity20261021Feature || feature == PHPBoundedNativeBuildFeature
	}
	version, scoped := phpSecurityBinding(m.ID)
	targetScoped := false
	for _, id := range []string{"php-82", "php-83", "php-84", "php-85"} {
		v, _ := phpSecurityBinding(id)
		targetScoped = targetScoped || m.Delivery.Target == "php-"+v
	}
	needs := false
	if scoped {
		base, _, _ := strings.Cut(m.Version, "-")
		comparison, valid := CompareVersions(base, version)
		if !valid {
			return true, errors.New("PHP 安全应用包版本无法核对")
		}
		needs = comparison >= 0
	}
	if !has && !needs && !targetScoped {
		return false, nil
	}
	if !scoped || m.Delivery.Provider != "runtime" || m.Delivery.Target != "php-"+version || m.Delivery.ManageRoute != "runtimes" {
		return true, errors.New("PHP 安全更新须绑定固定官方补丁、对应分支目标和独立处理器")
	}
	required := []string{PHPSecurity20261021Feature}
	switch m.Version {
	case version + "-compat1":
		// Historical bytes remain interpretable without borrowing compat2's
		// bounded-build authority or silently changing their package revision.
		if len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != PHPSecurity20261021Feature {
			return true, errors.New("PHP compat1 包须保留原独立安全处理器声明")
		}
	case version + "-compat2":
		security, bounded := false, false
		for _, feature := range m.RequiredPanelFeatures {
			security = security || feature == PHPSecurity20261021Feature
			bounded = bounded || feature == PHPBoundedNativeBuildFeature
		}
		if len(m.RequiredPanelFeatures) != 2 || !security || !bounded {
			return true, errors.New("PHP compat2 包须同时声明固定安全补丁与有界原生构建处理器")
		}
		required = append(required, PHPBoundedNativeBuildFeature)
	default:
		return true, errors.New("PHP 安全更新只接受审核的完整 compat1 或 compat2 包版本")
	}
	for _, feature := range required {
		if available == nil || !available(feature) {
			return true, fmt.Errorf("面板处理器不支持 %s；请先升级面板，未安装或更新应用", feature)
		}
	}
	return true, nil
}
