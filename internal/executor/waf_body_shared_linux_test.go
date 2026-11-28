//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func publishSharedFixture(t *testing.T, s *Service, plan []wafConfigChange) {
	t.Helper()
	tx, err := s.startWAFTransaction(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range plan {
		if err := wafApplyChange(c, true); err != nil {
			t.Fatal(err)
		}
	}
	tx.State = "committed"
	if err := s.finishWAFTransaction(tx); err != nil {
		t.Fatal(err)
	}
}

func TestWAFSharedMigrationPlanKeepsOldBytesAndRecoversFreshReader(t *testing.T) {
	s, cfg, id := wafBodyPlanFixture(t)
	old, err := s.planWAFConfigurationVersion(cfg, false, "2.5.2")
	if err != nil {
		t.Fatal(err)
	}
	publishSharedFixture(t, s, old)
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Revision++
	plan, err := s.planWAFConfigurationVersion(cfg, false, "2.6.0")
	if err != nil || s.verifyWAFVersionUpgradePlan(manifest, cfg, "2.6.0", plan) != nil {
		t.Fatal("versioned migration failed its independent old/new render", err)
	}
	for _, c := range plan {
		if ok, err := s.wafCurrentMatches(c, false); err != nil || !ok {
			t.Fatal("planning changed old state", c.Path, err)
		}
	}
	if _, err := s.startWAFTransaction(plan); err != nil {
		t.Fatal(err)
	}
	for _, c := range plan {
		if c.Path != s.softwareManifestPath("nginx-waf") {
			if err := wafApplyChange(c, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	fresh := New(s.Config)
	if restored, err := fresh.recoverWAFTransaction(); err != nil || !restored {
		t.Fatal("new reader did not recover uncommitted shared format", err)
	}
	for _, c := range plan {
		if ok, err := fresh.wafCurrentMatches(c, false); err != nil || !ok {
			t.Fatal("old bytes/owners/modes/absence not restored", c.Path, err)
		}
	}
	publishSharedFixture(t, s, plan)
	if _, err := s.planWAFConfigurationVersion(cfg, false, "2.5.2"); err == nil {
		t.Fatal("shared format was implicitly downgraded by a historical action")
	}
	if again, err := s.planWAFConfigurationVersion(cfg, false, "2.6.0"); err != nil || len(again) != 0 {
		t.Fatal("shared format not stable", len(again), err)
	}
	child, err := os.ReadFile(s.systemPath("/etc/panel/waf/body.d/" + id + ".conf"))
	if err != nil || strings.Contains(string(child), "Include ") {
		t.Fatal("shared site still parses a full CRS", err)
	}
	cfg.Policy.Mode = "off"
	cfg.Policy.Revision++
	off, err := s.planWAFConfigurationVersion(cfg, false, "2.6.0")
	if err != nil {
		t.Fatal(err)
	}
	publishSharedFixture(t, s, off)
	for _, path := range []string{wafSharedBodyPath, wafNativeMetadataPath, "/etc/panel/waf/body.d/" + id + ".conf"} {
		if _, err := os.Lstat(s.systemPath(path)); !os.IsNotExist(err) {
			t.Fatal("disabled shared policy retained a live rule", path, err)
		}
	}
}

func TestWAFSharedPlanRejectsForeignAndModifiedFilesBeforeWriting(t *testing.T) {
	for _, kind := range []string{"unregistered", "shared-edit", "missing-shared", "loader-edit", "scope-edit"} {
		t.Run(kind, func(t *testing.T) {
			s, cfg, id := wafBodyPlanFixture(t)
			version := "2.6.0"
			if kind == "unregistered" {
				version = "2.5.2"
			}
			plan, err := s.planWAFConfigurationVersion(cfg, false, version)
			if err != nil {
				t.Fatal(err)
			}
			publishSharedFixture(t, s, plan)
			path := s.systemPath(wafSharedBodyPath)
			if kind == "loader-edit" {
				path = s.systemPath(wafNativeMetadataPath)
			} else if kind == "scope-edit" {
				path = s.systemPath("/etc/panel/waf/body.d/" + id + ".conf")
			}
			if kind == "missing-shared" {
				err = os.Remove(path)
			} else {
				err = os.WriteFile(path, []byte("# unregistered private fixture edit\n"), 0640)
			}
			if err != nil {
				t.Fatal(err)
			}
			mainBefore, _ := os.ReadFile(s.Config.NginxConf)
			if _, err := s.planWAFConfigurationVersion(cfg, false, "2.6.0"); err == nil {
				t.Fatal("foreign/modified file admitted", kind)
			}
			mainAfter, _ := os.ReadFile(s.Config.NginxConf)
			if string(mainAfter) != string(mainBefore) {
				t.Fatal("failed plan changed active main config")
			}
		})
	}
}

func TestWAFSharedJointGuardIncludesBaseRulesAndRejectsTampering(t *testing.T) {
	for _, kind := range []string{"valid", "missing-base", "changed-base", "changed-loader"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixtureVersion(t, "2.6.0")
			if kind != "valid" {
				for i, c := range g.WAF.Files.Changes {
					if kind == "missing-base" && c.Path == s.systemPath(wafSharedBodyPath) {
						g.WAF.Files.Changes = append(g.WAF.Files.Changes[:i], g.WAF.Files.Changes[i+1:]...)
						break
					}
					if kind == "changed-base" && c.Path == s.systemPath(wafSharedBodyPath) || kind == "changed-loader" && c.Path == s.systemPath(wafNativeMetadataPath) {
						g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# changed\n")...)
						break
					}
				}
			}
			err := validateNginxGuard(s, g)
			if kind == "valid" && err != nil || kind != "valid" && err == nil {
				t.Fatal(kind, err)
			}
			if kind == "valid" {
				for _, c := range g.WAF.Files.Changes {
					if err := wafApplyChange(c, true); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.restoreNginxWAFGuardFiles(g); err != nil {
					t.Fatal(err)
				}
				for _, c := range g.WAF.Files.Changes {
					if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, false); err != nil || !ok {
						t.Fatal("shared joint rollback incomplete", filepath.Base(c.Path), err)
					}
				}
			}
		})
	}
}

func TestWAFSharedAuthenticatedNativeRecoveryRequiresExactBaseAndLoader(t *testing.T) {
	for _, kind := range []string{"valid", "missing-base", "changed-base", "changed-loader"} {
		t.Run(kind, func(t *testing.T) {
			v, engine, sites := nativePolicySourceFixtureVersion(t, "block", "2.6.0")
			switch kind {
			case "missing-base":
				delete(v.files, strings.TrimPrefix(wafSharedBodyPath, "/"))
			case "changed-base":
				v.files[strings.TrimPrefix(wafSharedBodyPath, "/")] = []byte("SecRuleEngine Off\n")
			case "changed-loader":
				v.files[strings.TrimPrefix(wafNativeMetadataPath, "/")] = []byte(wafNativeMetadataConfig)
			}
			plan, err := buildRecoveryNativeWAFPlan(v, engine, sites)
			if kind == "valid" && (err != nil || plan.Sites != 1) || kind != "valid" && err == nil {
				t.Fatal(kind, err)
			}
		})
	}
}
