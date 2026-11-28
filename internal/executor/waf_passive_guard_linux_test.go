//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func wafPassiveGuardFixture(t *testing.T, mode string, active bool) (*Service, nginxGuard) {
	t.Helper()
	s, cfg, _ := wafBodyPlanFixture(t)
	if !active {
		cfg.Body = nil
	}
	version := "2.5.2"
	state := "pending"
	if mode == "noop" {
		version = "2.6.0"
		state = "committed"
	}
	plan, err := s.planWAFConfigurationVersion(cfg, false, version)
	if err != nil {
		t.Fatal(err)
	}
	publishSharedFixture(t, s, plan)
	var engine wafEngineBuildRecord
	if active {
		engine = wafFixtureReadyRecord()
		engine.JobID = cfg.Body.EngineJobID
		engine.Prefix = filepath.Join(wafNativeEngines, engine.JobID)
	}
	if mode != "noop" {
		cfg.Policy.Revision++
	}
	plan, err = s.planWAFConfigurationVersion(cfg, false, "2.6.0")
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.prepareNginxWAFGuardDetails(nginxGuard{JobID: core.ID(), OldID: "nginx-system", NewID: "nginx-system", State: state}, engine, engine, plan, 3, core.ID(), mode)
	if err != nil {
		t.Fatal(err)
	}
	return s, g
}

func TestWAFPassiveMetadataEveryPartialPublicationRestoresOriginalSet(t *testing.T) {
	_, base := wafPassiveGuardFixture(t, "metadata", false)
	for cut := 0; cut <= len(base.WAF.Files.Changes); cut++ {
		t.Run(string(rune('a'+cut)), func(t *testing.T) {
			s, g := wafPassiveGuardFixture(t, "metadata", false)
			for _, c := range g.WAF.Files.Changes[:cut] {
				if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
					if err := wafApplyChange(c, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			fresh := New(s.Config)
			if err := validateNginxGuard(fresh, g); err != nil {
				t.Fatal("partial live state affected original images", err)
			}
			if err := fresh.restoreNginxWAFGuardFiles(g); err != nil {
				t.Fatal(err)
			}
			for _, c := range g.WAF.Files.Changes {
				if ok, err := fresh.nginxWAFTransactionService().wafCurrentMatches(c, false); err != nil || !ok {
					t.Fatal("original data/mode/owner/absence lost", c.Path, err)
				}
			}
			if r, err := fresh.wafUpgradeReceipt(g, g.WAF.SoftwareJobID, g.JobID); err != nil || r.Operation != "metadata" || r.EngineJobID != "" {
				t.Fatal(r, err)
			}
		})
	}
}

func TestWAFPassiveNoopBindsCurrentRulesWithoutAnyWritableDifference(t *testing.T) {
	for _, active := range []bool{false, true} {
		s, g := wafPassiveGuardFixture(t, "noop", active)
		if err := validateNginxGuard(s, g); err != nil {
			t.Fatal(err)
		}
		if nginxSwitchReceipt(g) != nil {
			t.Fatal("software noop changed runtime inventory")
		}
		r, err := s.wafUpgradeReceipt(g, g.WAF.SoftwareJobID, g.JobID)
		if err != nil || r.Operation != "noop" || r.Revision != r.BeforeRevision {
			t.Fatal(r, err)
		}
		for _, c := range g.WAF.Files.Changes {
			if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
				t.Fatal("noop contains writes", c.Path)
			}
		}
		g.State = "pending"
		if validateNginxGuard(s, g) == nil {
			t.Fatal("noop invented a pending runtime mutation")
		}
	}
}

func TestWAFPassiveGuardRejectsSemanticTamperingWithRecomputedDigests(t *testing.T) {
	for _, kind := range []string{"job", "mode", "nginx", "engine", "main", "manifest", "rules", "missing"} {
		t.Run(kind, func(t *testing.T) {
			s, g := wafPassiveGuardFixture(t, "metadata", false)
			switch kind {
			case "job":
				g.WAF.SoftwareJobID = g.JobID
			case "mode":
				g.WAF.SoftwareMode = "uninstall"
			case "nginx":
				g.NewID = "nginx-1.30.4"
			case "engine":
				g.WAF.OldEngine = wafFixtureReadyRecord()
			}
			for i, c := range g.WAF.Files.Changes {
				if kind == "main" && c.Path == s.Config.NginxConf {
					g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# changed\n")...)
				}
				if kind == "manifest" && c.Path == s.softwareManifestPath("nginx-waf") {
					var m softwareManifest
					json.Unmarshal(c.NextData, &m)
					m.InstalledAt = core.Now() + "changed"
					g.WAF.Files.Changes[i].NextData, _ = json.MarshalIndent(m, "", "  ")
					g.WAF.Files.Changes[i].NextData = append(g.WAF.Files.Changes[i].NextData, '\n')
				}
				if kind == "rules" && c.Path == s.systemPath(wafNativeMetadataPath) {
					g.WAF.Files.Changes[i].OldExists = true
					g.WAF.Files.Changes[i].NextExists = true
					g.WAF.Files.Changes[i].OldData = []byte("unexpected native rules")
					g.WAF.Files.Changes[i].NextData = g.WAF.Files.Changes[i].OldData
					g.WAF.Files.Changes[i].OldOwner = &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
					g.WAF.Files.Changes[i].NextOwner = g.WAF.Files.Changes[i].OldOwner
				}
			}
			if kind == "missing" {
				g.WAF.Files.Changes = g.WAF.Files.Changes[1:]
			}
			g.WAF.Files.Digests = map[string]string{}
			for _, c := range g.WAF.Files.Changes {
				g.WAF.Files.Digests[c.Path+":old"] = core.Hash(string(c.OldData))
				g.WAF.Files.Digests[c.Path+":next"] = core.Hash(string(c.NextData))
			}
			if validateNginxGuard(s, g) == nil {
				t.Fatal("passive guard accepted changed semantics", kind)
			}
		})
	}
}
