package core

import (
	"runtime"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestWAFUpdateRequiresExactCompiledImplementationVersion(t *testing.T) {
	if ValidateSoftwareUpdate("nginx-waf", WAFVersion) != nil {
		t.Fatal("current exact handler rejected")
	}
	wantCompatibility := runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	for _, version := range []string{appcatalog.CountryDataDebian12Version, appcatalog.CountryDataUbuntuLTSVersion} {
		if got := ValidateSoftwareUpdate("nginx-waf", version) == nil; got != wantCompatibility {
			t.Fatal("signed application capability differs from compiled platform", version)
		}
	}
	for _, version := range []string{"2.5.1", "2.5.2", "2.5.2-dev", "2.5.2.0", "2.5.3", "2.6.0-dev", "2.6.0.0", "2.6.1-preview", "2.6.3", "", "unknown"} {
		t.Run(version, func(t *testing.T) {
			if ValidateSoftwareUpdate("nginx-waf", version) == nil {
				t.Fatal("unimplemented WAF update version accepted", version)
			}
		})
	}
}
