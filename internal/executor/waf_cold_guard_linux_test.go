//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestWAFColdPublicationChargesTargetFormatWhileOldManifestIsWithheld(t *testing.T) {
	s, g := wafColdGuardFixture(t)
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil || before.Version != "2.5.2" {
		t.Fatal("old installed manifest", before.Version, err)
	}
	policy, err := s.nginxWAFGuardValidationPolicy(g)
	if err != nil || policy.Version != "2.6.0" || policy.Scopes == 0 {
		t.Fatal("target image was not used for native memory admission", policy, err)
	}
	calls := 0
	s.Config.RunWait = func(context.Context, time.Duration, string, ...string) (string, error) {
		calls++
		live, err := s.readSoftwareManifest("nginx-waf")
		if err != nil || live.Version != before.Version {
			t.Fatal("manifest published before native/runtime checks", live.Version, err)
		}
		for _, c := range g.WAF.Files.Changes {
			if c.Path != s.softwareManifestPath("nginx-waf") && c.Path != s.systemPath(nginxActiveFile) {
				if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, true); err != nil || !ok {
					t.Fatal("parser did not receive saved target rules", c.Path, err)
				}
			}
		}
		return "configuration verified", nil
	}
	if err := s.publishNginxWAFFiles(context.Background(), g); err != nil || calls != 1 {
		t.Fatal("target publication", calls, err)
	}
}

func wafColdGuardFixture(t *testing.T) (*Service, nginxGuard) {
	t.Helper()
	s, cfg, _ := wafBodyPlanFixture(t)
	old, err := s.planWAFConfigurationVersion(cfg, false, "2.5.2")
	if err != nil {
		t.Fatal(err)
	}
	publishSharedFixture(t, s, old)
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Revision++
	plan, err := s.planWAFConfigurationVersion(cfg, false, "2.6.0")
	if err != nil || s.verifyWAFVersionUpgradePlan(before, cfg, "2.6.0", plan) != nil {
		t.Fatal("cold migration source images", err)
	}
	engine := wafFixtureReadyRecord()
	engine.JobID, engine.Prefix = cfg.Body.EngineJobID, filepath.Join(wafNativeEngines, cfg.Body.EngineJobID)
	g, err := s.prepareNginxWAFGuardFormat(nginxGuard{JobID: core.ID(), OldID: "nginx-system", NewID: "nginx-system", State: "pending"}, engine, engine, plan, 2)
	if err != nil {
		t.Fatal(err)
	}
	return s, g
}

func TestWAFColdGuardEveryPartialPublishAuthenticatesAndRestoresExactSet(t *testing.T) {
	_, initial := wafColdGuardFixture(t)
	for cut := 0; cut <= len(initial.WAF.Files.Changes); cut++ {
		t.Run(string(rune('a'+cut)), func(t *testing.T) {
			s, g := wafColdGuardFixture(t)
			dir := filepath.Join(s.Config.StateDir, "nginx-switches")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(g)
			if err := atomicWrite(filepath.Join(dir, g.JobID+".json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			kept := map[string]os.FileInfo{}
			for _, c := range g.WAF.Files.Changes {
				if c.OldExists && c.NextExists && bytes.Equal(c.OldData, c.NextData) {
					kept[c.Path], _ = os.Stat(c.Path)
				}
			}
			for _, c := range g.WAF.Files.Changes[:cut] {
				if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
					if err := wafApplyChange(c, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			fresh := New(s.Config)
			record, err := readNginxGuardWithService(fresh, dir, g.JobID)
			if err != nil {
				// Validation must use the saved images, not the live manifest,
				// which may already be the new version or any partial prefix.
				t.Fatal("new reader rejected a valid partial publication", err)
			}
			if err := fresh.restoreNginxWAFGuardFiles(record); err != nil {
				t.Fatal(err)
			}
			for _, c := range record.WAF.Files.Changes {
				if ok, err := fresh.nginxWAFTransactionService().wafCurrentMatches(c, false); err != nil || !ok {
					t.Fatal("original data/mode/owner/absence lost", c.Path, err)
				}
			}
			for name, before := range kept {
				after, err := os.Stat(name)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("unchanged business configuration was replaced", name, err)
				}
			}
			if err := fresh.restoreNginxWAFGuardFiles(record); err != nil {
				t.Fatal("repeated recovery is not idempotent", err)
			}
		})
	}
}

func TestWAFColdGuardSemanticChangesRejectedEvenWithRecomputedDigests(t *testing.T) {
	for _, kind := range []string{"runtime-format", "different-nginx", "different-engine", "selector", "missing-site", "missing-shared", "revision", "policy", "PHP", "loader", "shared", "owner", "mode", "unrelated"} {
		t.Run(kind, func(t *testing.T) {
			s, g := wafColdGuardFixture(t)
			switch kind {
			case "runtime-format":
				g.WAF.Format = 1
			case "different-nginx":
				g.NewID = "nginx-1.30.4"
			case "different-engine":
				g.WAF.NewEngine.JobID = core.ID()
			}
			for i, c := range g.WAF.Files.Changes {
				switch {
				case kind == "selector" && c.Path == s.systemPath(nginxActiveFile):
					g.WAF.Files.Changes[i].NextExists = true
					g.WAF.Files.Changes[i].NextMode = 0600
					g.WAF.Files.Changes[i].NextData = []byte(`{"id":"nginx-system"}`)
					g.WAF.Files.Changes[i].NextOwner = &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
				case kind == "missing-site" && filepath.Dir(c.Path) == s.Config.ConfDir, kind == "missing-shared" && c.Path == s.systemPath(wafSharedBodyPath):
					g.WAF.Files.Changes = append(g.WAF.Files.Changes[:i], g.WAF.Files.Changes[i+1:]...)
					goto changed
				case (kind == "revision" || kind == "policy") && c.Path == s.softwareManifestPath("nginx-waf"):
					var m softwareManifest
					json.Unmarshal(c.NextData, &m)
					cfg, _ := core.DecodeWAFConfig(m.Settings)
					if kind == "revision" {
						cfg.Policy.Revision++
					} else {
						cfg.Body.Sites[0].Policy.Threshold++
					}
					m.Settings = core.WAFSettings(cfg)
					g.WAF.Files.Changes[i].NextData, _ = json.MarshalIndent(m, "", "  ")
					g.WAF.Files.Changes[i].NextData = append(g.WAF.Files.Changes[i].NextData, '\n')
				case kind == "PHP" && filepath.Dir(c.Path) == s.Config.ConfDir:
					g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# changed PHP binding\n")...)
				case kind == "loader" && c.Path == s.systemPath(wafNativeMetadataPath), kind == "shared" && c.Path == s.systemPath(wafSharedBodyPath):
					g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# changed\n")...)
				case kind == "owner" && c.Path == s.Config.NginxConf:
					g.WAF.Files.Changes[i].NextOwner = &fileOwner{UID: 12345, GID: 12345}
				case kind == "mode" && c.Path == s.Config.NginxConf:
					g.WAF.Files.Changes[i].NextMode = 0600
				}
			}
		changed:
			if kind == "unrelated" {
				path := filepath.Join(s.Config.ConfDir, strings.Repeat("f", 32)+".conf")
				g.WAF.Files.Changes = append(g.WAF.Files.Changes, wafConfigChange{Path: path})
			}
			g.WAF.Files.Digests = map[string]string{}
			for _, c := range g.WAF.Files.Changes {
				g.WAF.Files.Digests[c.Path+":old"] = core.Hash(string(c.OldData))
				g.WAF.Files.Digests[c.Path+":next"] = core.Hash(string(c.NextData))
			}
			if err := validateNginxGuard(s, g); err == nil {
				t.Fatal("cold migration accepted changed semantics", kind)
			}
		})
	}
}

func TestWAFColdGuardExternalEditRefusesAllRecoveryWrites(t *testing.T) {
	s, g := wafColdGuardFixture(t)
	for _, c := range g.WAF.Files.Changes {
		if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
			if err := wafApplyChange(c, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := s.systemPath(wafSharedBodyPath)
	if err := os.WriteFile(path, []byte("# external operator edit\n"), 0640); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, c := range g.WAF.Files.Changes {
		data, _ := os.ReadFile(c.Path)
		before[c.Path] = string(data)
	}
	if err := s.restoreNginxWAFGuardFiles(g); err == nil {
		t.Fatal("external shared rule edit overwritten")
	}
	for name, want := range before {
		got, _ := os.ReadFile(name)
		if string(got) != want {
			t.Fatal("recovery wrote before checking its complete set", name)
		}
	}
}

func TestWAFColdCommitIsNeverARuntimeSwitchReceipt(t *testing.T) {
	_, g := wafColdGuardFixture(t)
	g.State = "committed"
	if nginxSwitchReceipt(g) != nil {
		t.Fatal("software format migration advertised a runtime selection change")
	}
}
