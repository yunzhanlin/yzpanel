package appcatalog

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

const HardeningJournalFeature = "hardening-reversible-journal-v1"
const WAFBoundHealthFeature = "waf-bound-health-v1"
const WAFSharedRulesFeature = "waf-shared-rules-update-v1"
const IntrusionJournalFeature = "intrusion-preserving-journal-v2"
const IntrusionRegistryID = "anti-intrusion"

// CheckPanelRequirements is shared by read-only availability checks and the
// action gate. Inspection must never infer a feature from a version label.
func CheckPanelRequirements(m Manifest) error {
	return validatePanelRequirements(m, panelFeatureAvailable)
}

// A checksum-bound requirement is authority only for the compiled handler.
// Never infer support for unrelated applications from a catalog's version.
func panelFeatureAvailable(feature string) bool {
	return runtime.GOOS == "linux" && (feature == HardeningJournalFeature || feature == WAFBoundHealthFeature || feature == WAFSharedRulesFeature || feature == RuntimePackageVersionFeature)
}

func validatePanelRequirements(m Manifest, available func(string) bool) error {
	if m.ID == IntrusionRegistryID || m.Delivery.Target == "intrusion-prevention" {
		base, _, _ := strings.Cut(m.Version, "-")
		comparison, valid := CompareVersions(base, "1.1.0")
		if !valid || comparison >= 0 && (m.ID != IntrusionRegistryID || m.Version != "1.1.0" || len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != IntrusionJournalFeature) {
			return errors.New("防入侵1.1.0仅接受固定完整版本及保留原封禁事务处理器声明")
		}
	}
	if scoped, err := validatePHPSecurityRequirement(m, available); scoped {
		return err
	}
	if scoped, err := validateRuntimePackageRequirement(m, available); scoped {
		return err
	}
	if m.ID == "nginx-waf" {
		base, _, _ := strings.Cut(m.Version, "-")
		comparison, valid := CompareVersions(base, "2.5.2")
		if !valid {
			return errors.New("Nginx WAF 处理器版本无法核对")
		}
		if comparison >= 0 {
			expected := map[string]string{"2.5.2": WAFBoundHealthFeature, "2.6.0": WAFSharedRulesFeature}[m.Version]
			if expected == "" || len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != expected {
				return errors.New("Nginx WAF 仅接受已审核的固定完整版本及对应处理器声明")
			}
		}
	}
	if m.ID == "system-hardening" {
		base, _, _ := strings.Cut(m.Version, "-")
		comparison, valid := CompareVersions(base, "1.1.0")
		if !valid {
			return errors.New("系统加固处理器版本无法核对")
		}
		if comparison >= 0 && (m.Version != "1.1.0" || len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != HardeningJournalFeature) {
			return errors.New("系统加固1.1.0仅接受固定完整版本及可逆持久事务处理器声明")
		}
	}
	if len(m.RequiredPanelFeatures) == 0 {
		return nil
	}
	if len(m.RequiredPanelFeatures) > 8 || m.Delivery.Provider != "panel-module" || available == nil {
		return errors.New("应用面板处理器要求无效")
	}
	seen := map[string]bool{}
	for _, feature := range m.RequiredPanelFeatures {
		if !idPattern.MatchString(feature) || seen[feature] {
			return errors.New("应用面板处理器要求无效或重复")
		}
		seen[feature] = true
		if feature == IntrusionJournalFeature && (m.ID != IntrusionRegistryID || m.Version != "1.1.0" || m.Delivery.Target != "intrusion-prevention" || m.Delivery.ManageRoute != "security") {
			return errors.New("防入侵事务处理器声明不属于该应用版本或管理入口")
		}
		if feature == HardeningJournalFeature && (m.ID != "system-hardening" || m.Delivery.Target != m.ID) {
			return errors.New("加固事务处理器声明不属于该应用")
		}
		if feature == WAFBoundHealthFeature && (m.ID != "nginx-waf" || m.Version != "2.5.2" || m.Delivery.Target != m.ID || m.Delivery.ManageRoute != "security") {
			return errors.New("WAF 站点绑定处理器声明不属于该应用版本或管理入口")
		}
		if feature == WAFSharedRulesFeature && (m.ID != "nginx-waf" || m.Version != "2.6.0" || m.Delivery.Target != m.ID || m.Delivery.ManageRoute != "security") {
			return errors.New("WAF 共享规则更新处理器声明不属于该应用版本或管理入口")
		}
		if !available(feature) {
			return fmt.Errorf("面板处理器不支持 %s；请先升级面板，未安装或更新应用", feature)
		}
	}
	return nil
}
