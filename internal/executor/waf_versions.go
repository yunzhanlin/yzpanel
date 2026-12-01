package executor

import (
	"local/panel/internal/appcatalog"
	"local/panel/internal/core"
)

func wafRetentionVersion(version string) bool {
	return version == "2.5.0" || version == "2.5.1" || version == "2.5.2" || version == core.WAFVersion || wafSharedRulesVersion(version)
}
func wafBodyRotationVersion(version string) bool {
	return version == "2.4.0" || wafRetentionVersion(version)
}

func wafBoundHealthVersion(version string) bool {
	return version == "2.5.2" || wafSharedRulesVersion(version)
}

// Closed renderer format, independent from package signatures and the panel's
// release version. The development candidate still needs installed acceptance.
func wafSharedRulesVersion(version string) bool { return core.WAFCountryVersion(version) }

func wafSharedVersionAdvance(before, after string) bool {
	return before == core.WAFCountryDataVersion && after == appcatalog.CountryDataDebian12Version
}

func wafConfigurationImplementationVersion(installed string) string {
	if wafSharedRulesVersion(installed) {
		return installed
	}
	return core.WAFVersion
}

// Existing authenticated 2.5.1 backups retain their exact saved rules. An
// application update is a separate transaction after recovery, never a text
// rewrite of a signed source or an implicit adoption of a future version.
func wafNativeRecoveryVersion(version string) bool {
	return version == "2.5.1" || version == "2.5.2" || version == core.WAFVersion || wafSharedRulesVersion(version)
}
