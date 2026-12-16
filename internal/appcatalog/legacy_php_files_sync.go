package appcatalog

import "errors"

const LegacyPHPFilesSyncFeature = "legacy-php-files-sync-v1"

func validateLegacyPHPFilesSyncRequirement(m Manifest, available func(string) bool) (bool, error) {
	php80 := m.ID == "php-80" && m.Version == "8.0.30-compat2"
	php80Extra := m.ID == "php-80" && m.Version == "8.0.30-compat3"
	php81 := m.ID == "php-81" && m.Version == "8.1.34-compat2"
	php81Extra := m.ID == "php-81" && m.Version == "8.1.34-compat3"
	mentionsFeature := false
	for _, feature := range m.RequiredPanelFeatures {
		mentionsFeature = mentionsFeature || feature == LegacyPHPFilesSyncFeature
	}
	if !php80 && !php81 && !php80Extra && !php81Extra && !mentionsFeature {
		return false, nil
	}
	target := m.Delivery.Target
	templateMatches := php80 && target == "php-legacy-80-bullseye-compat2" ||
		php81 && target == "php-legacy-81-bookworm-compat2"
	templateMatches = templateMatches || php80Extra && target == "php-legacy-80-bullseye-compat3"
	templateMatches = templateMatches || php81Extra && target == "php-legacy-81-bookworm-compat3"
	if !templateMatches || m.Risk != "eol" || m.Delivery.Provider != "compose" ||
		m.Delivery.Isolation != "legacy-container" || m.Delivery.ManageRoute != "docker" ||
		len(m.RequiredPanelFeatures) != 1 || !mentionsFeature {
		return true, errors.New("PHP 8.0/8.1 兼容版本须声明对应隔离模板与固定文件同步处理器")
	}
	if available == nil || !available(LegacyPHPFilesSyncFeature) {
		return true, errors.New("当前面板不支持隔离 PHP 文件同步，请升级面板后安装")
	}
	return true, nil
}
