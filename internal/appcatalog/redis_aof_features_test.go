package appcatalog

import (
	"runtime"
	"strings"
	"testing"
)

func TestRedisAOFPackageBindsExactReplayHandlerAndHistoricalReceipts(t *testing.T) {
	valid := Manifest{ID: "redis", Version: RedisAOFReplayPackageVersion, Delivery: Delivery{Provider: "runtime", Target: "redis-8.2.11", ManageRoute: "databases"}, RequiredPanelFeatures: []string{RedisAOFReplayFeature}}
	available := func(f string) bool { return f == RedisAOFReplayFeature }
	if err := validatePanelRequirements(valid, available); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []func(string) bool{nil, func(string) bool { return false }} {
		if err := validatePanelRequirements(valid, missing); err == nil || !strings.Contains(err.Error(), RedisAOFReplayFeature) {
			t.Fatal("old programme admitted the new signed package", err)
		}
	}
	supported := runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	if err := CheckPanelRequirements(valid); (err == nil) != supported {
		t.Fatal("compiled handler available on an unsupported programme", err)
	}
	for _, version := range []string{"8.2.10", "8.2.10-compat1", "8.2.11", "8.2.11-compat1", "8.2.11-compat2"} {
		m := valid
		m.Version = version
		m.RequiredPanelFeatures = nil
		m.Delivery.Target = "redis-" + strings.Split(version, "-")[0]
		if err := validatePanelRequirements(m, nil); err != nil {
			t.Fatal("historical receipt identity changed", version, err)
		}
	}
	for _, kind := range []string{"missing", "duplicate", "extra", "foreign-id", "provider", "target", "route", "future", "alias", "numeric-alias", "old-label", "foreign-feature"} {
		t.Run(kind, func(t *testing.T) {
			m := valid
			m.RequiredPanelFeatures = append([]string{}, valid.RequiredPanelFeatures...)
			switch kind {
			case "missing":
				m.RequiredPanelFeatures = nil
			case "duplicate":
				m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, RedisAOFReplayFeature)
			case "extra":
				m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, RuntimePackageVersionFeature)
			case "foreign-id":
				m.ID = "other"
			case "provider":
				m.Delivery.Provider = "panel-module"
			case "target":
				m.Delivery.Target = "redis-8.2.10"
			case "route":
				m.Delivery.ManageRoute = "runtimes"
			case "future":
				m.Version = "8.2.12-compat3"
				m.RequiredPanelFeatures = nil
			case "alias":
				m.Version += "-unreviewed"
				m.RequiredPanelFeatures = nil
			case "numeric-alias":
				m.Version = "8.2.11-compat03"
				m.RequiredPanelFeatures = nil
			case "old-label":
				m.Version = "8.2.11-compat1"
			case "foreign-feature":
				m.ID = "nginx"
				m.Version = "1.30.6-compat1"
				m.Delivery.Target = "nginx-1.30.6"
			}
			if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
				t.Fatal("version/identity bypassed the exact replay package", kind)
			}
		})
	}
}
