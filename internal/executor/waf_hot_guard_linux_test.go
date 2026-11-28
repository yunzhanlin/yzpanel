//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"testing"
)

func TestWAFHistoricalNativeBlocksHotWritersButNotOwnRecoveryAdmission(t *testing.T) {
	s, cfg, _ := wafBodyPlanFixture(t)
	plan, err := s.planWAFConfigurationVersion(cfg, false, "2.5.2")
	if err != nil {
		t.Fatal(err)
	}
	publishSharedFixture(t, s, plan)
	before, _ := os.ReadFile(s.softwareManifestPath("nginx-waf"))
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("blocked hot mutation reached native command")
		return "", nil
	}
	for _, run := range []func() error{
		s.requireSharedWAFForHotMutation, s.sharedWebMutationGuard,
		func() error { return s.applyWAF(context.Background(), core.WAFSettings(cfg), false, func(string) {}) },
		func() error { return s.uninstallWAF(context.Background(), func(string) {}) },
		func() error {
			unlock, err := s.lockWebMutationContext(context.Background(), true)
			if unlock != nil {
				unlock()
			}
			return err
		},
		func() error {
			unlock, err := s.lockSiteWebMutation(context.Background())
			if unlock != nil {
				unlock()
			}
			return err
		},
	} {
		if run() == nil {
			t.Fatal("old full CRS bypassed controlled update")
		}
	}
	if err := s.sharedSiteMutationGuard(); err != nil {
		t.Fatal("independent recovery blocked by old format", err)
	}
	unlock, err := s.lockWebMutationAdmission(context.Background(), true, true)
	if err != nil {
		t.Fatal("normal controlled update cannot take recovery admission", err)
	}
	unlock()
	after, _ := os.ReadFile(s.softwareManifestPath("nginx-waf"))
	if string(before) != string(after) {
		t.Fatal("rejected operation changed old manifest")
	}
}

func TestWAFHistoricalMetadataCannotUpgradeThroughOrdinarySaveOrDirectHelper(t *testing.T) {
	s, cfg := wafLegacy201Fixture(t)
	if err := s.requireSharedWAFForHotMutation(); err != nil {
		t.Fatal("metadata-only app incorrectly treated as loaded full CRS", err)
	}
	if _, err := s.prepareWAFSettings(core.WAFSettings(cfg), false); err == nil {
		t.Fatal("ordinary save implicitly upgraded application")
	}
	if err := s.updateSoftware(context.Background(), "nginx-waf", core.WAFVersion, func(string) {}); err == nil {
		t.Fatal("direct update bypassed original job")
	}
	if err := s.upgradeWAFLegacy(context.Background(), func(string) {}); err == nil {
		t.Fatal("old hot migration helper remained open")
	}
}
