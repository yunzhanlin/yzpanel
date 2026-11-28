package core

import "testing"

func TestWAFUpdateRequiresExactCompiledImplementationVersion(t *testing.T) {
	if ValidateSoftwareUpdate("nginx-waf", WAFVersion) != nil {
		t.Fatal("current exact handler rejected")
	}
	for _, version := range []string{"2.5.1", "2.5.2", "2.5.2-dev", "2.5.2.0", "2.5.3", "2.6.0-dev", "2.6.0.0", "2.6.1", "", "unknown"} {
		t.Run(version, func(t *testing.T) {
			if ValidateSoftwareUpdate("nginx-waf", version) == nil {
				t.Fatal("unimplemented WAF update version accepted", version)
			}
		})
	}
}
