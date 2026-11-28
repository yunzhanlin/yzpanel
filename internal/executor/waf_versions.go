package executor

import "local/panel/internal/core"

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
func wafSharedRulesVersion(version string) bool { return version == "2.6.0" }

// Existing authenticated 2.5.1 backups retain their exact saved rules. An
// application update is a separate transaction after recovery, never a text
// rewrite of a signed source or an implicit adoption of a future version.
func wafNativeRecoveryVersion(version string) bool {
	return version == "2.5.1" || version == "2.5.2" || version == core.WAFVersion || wafSharedRulesVersion(version)
}
