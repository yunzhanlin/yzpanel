//go:build linux

package executor

import "strings"

const wafEngineYZ2Version = "3.0.17-yz2"

func isClosedWAFEngineYZ2(state string, record wafEngineBuildRecord) bool {
	switch state {
	case "committed", "rolled_back", "aborted":
		return record.Engine == wafEngineYZ2Version
	default:
		return false
	}
}

// The older yz2 producer wrote version 2.6.0 before country instance records
// existed. Require the original version on both sides of a closed transition.
func wafGuardPreCountryInstance(g nginxGuard, before, after string) bool {
	return before == "2.6.0" && after == before &&
		isClosedWAFEngineYZ2(g.State, g.WAF.OldEngine) &&
		isClosedWAFEngineYZ2(g.State, g.WAF.NewEngine)
}

// The original source and asset pins for the 3.0.17-yz2 panel release.
// Retained only for closed Nginx/WAF recovery records; no builder uses them.
func wafEngineYZ2Sources() []wafEngineSource {
	return []wafEngineSource{
		{"modsecurity", "3.0.17", "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v3.0.17/modsecurity-v3.0.17.tar.gz", "f283b33d5c21130fd3a15c84a93a1abe12bd1949edaf44288b12af571b671a50", "official GitHub release asset SHA-256 digest; not a PGP claim"},
		{"modsecurity-nginx", "1.0.4", "https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v1.0.4/ModSecurity-nginx-v1.0.4.tar.gz", "6bdc7570911be884c1e43aaf85046137f9fde0cfa0dd4a55b853c81c45a13313", "official release .sha256 file"},
		{"owasp-crs", "4.30.0", "https://github.com/coreruleset/coreruleset/releases/download/v4.30.0/coreruleset-4.30.0-minimal.tar.gz", "3d678a41fd5aade34760127fef5dd64fd7a77848913fc0f70dde0cf467c94427", "official GitHub release asset SHA-256 digest; not a PGP claim"},
	}
}

func wafEngineYZ2AssetPins() map[string]string {
	return map[string]string{
		"modsecurity-NOTICES.txt":                 "98470b12d983dcc0b02a2537c1728d35b66e253e5c447ae9a646eb09bdeb8366",
		"modsecurity-nginx-bounded-events.patch":  "31ee0da5e27cf6ab203c29c51a7afab925efd49ca638b0a4ec2beb05af7f644d",
		"modsecurity-metadata-only-logs.patch":    "173027af3174dfc93394cc2a2fa69a11ae7a1ecfb8011afc9b0f690e165898fe",
		"modsecurity-nginx-private-context.patch": "6c752ff3d2b8b3e32bac9a3c51d179be3430e7c81a1bd211f12917471cc8495c",
		"modsecurity-LICENSE":                     "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
		"modsecurity-nginx-LICENSE":               "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
		"modsecurity-crs-LICENSE":                 "676a192d3fc5205a288934ee02c5f934b782b91604a4b93589ba64520a4fec13",
		"modsecurity-libinjection-COPYING":        "0f99a954c6c009245b50c8fbd64de90b8667350df40a72a0f2b2843a521d24c9",
		"modsecurity-mbedtls-LICENSE":             "9b405ef4c89342f5eae1dd828882f931747f71001cfba7d114801039b52ad09b",
		"modsecurity-tf-psa-crypto-LICENSE":       "da8c58f05f135a9d15e9ffad4ecf854cfcc1f014c8abfd75ba05f62630ccc118",
		"modsecurity-nginx-build-LICENSE":         "ececed0b0e7243a4766cbc62b26df4bd3513b41de3a07425da1679c836d06320",
	}
}

// Validate the exact historical version comment alongside the unchanged
// rendered directives. This string is confined to recovery-record readers.
func wafClosedHistoryBodyText(state string, record wafEngineBuildRecord, rendered string) string {
	if !isClosedWAFEngineYZ2(state, record) {
		return rendered
	}
	prefix := "# managed native WAF engine "
	suffix := " / connector " + wafBodyConnectorVersion + " / OWASP CRS " + wafBodyCRSVersion + "\n"
	return strings.Replace(rendered, prefix+wafBodyEngineVersion+suffix, prefix+wafEngineYZ2Version+suffix, 1)
}
