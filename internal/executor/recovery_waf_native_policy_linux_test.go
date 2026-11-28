//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func nativePolicySourceFixture(t *testing.T, mode string) (verifiedSystemBundle, wafEngineBuildRecord, []core.Site) {
	return nativePolicySourceFixtureVersion(t, mode, core.WAFVersion)
}

func nativePolicySourceFixtureVersion(t *testing.T, mode, version string) (verifiedSystemBundle, wafEngineBuildRecord, []core.Site) {
	t.Helper()
	engine := wafFixtureReadyRecord()
	site := core.Site{ID: strings.Repeat("1", 32), Domain: "native-recovery.invalid", Status: "running"}
	cfg := core.DefaultWAFConfig()
	cfg.Policy.Revision = 17
	policy := core.DefaultWAFBodyPolicy()
	policy.Mode = mode
	cfg.Body = &core.WAFBodyConfig{EngineJobID: engine.JobID, Sites: []core.WAFBodySitePolicy{{SiteID: site.ID, Policy: policy}}}
	rotation := core.DefaultWAFBodyLogRotation()
	rotation.Enabled = true
	cfg.BodyLogRotation = &rotation
	retention := core.DefaultWAFBodyLogRetention()
	cfg.BodyLogRetention = &retention
	manifest, _ := json.Marshal(softwareManifest{ID: "nginx-waf", Version: version, Settings: core.WAFSettings(cfg), InstalledAt: "2026-10-14T00:00:00Z"})
	main := "events {}\nhttp {\n  include /etc/panel/waf/http.d/*.conf;\n}\n"
	h, s := renderWAFPolicyVersion(cfg, version)
	files := map[string][]byte{"etc/panel/security-apps/nginx-waf.json": manifest, "etc/panel/waf/http.d/10-panel-waf.conf": []byte(h), "etc/panel/waf/server.d/10-panel-waf.conf": []byte(s)}
	// Rendering validates an existing root. Use only this fixture's private
	// directory; never create a synthetic site in the production sites tree.
	base, err := renderSiteConfig(site, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, on := core.WAFEffectiveBodyPolicy(cfg, site.ID)
	if on {
		base, err = renderWAFBodySite(base, site.ID, true)
		if err != nil {
			t.Fatal(err)
		}
	}
	base, err = renderWAFCCSite(base, site.ID, wafEffectiveMetadataMode(cfg, site.ID), true)
	if err != nil {
		t.Fatal(err)
	}
	files["etc/panel/sites-enabled/"+site.ID+".conf"] = []byte(base)
	main, err = renderWAFBodyLoader(main, engine.JobID, on)
	if err != nil {
		t.Fatal(err)
	}
	files["etc/nginx/nginx.conf"] = []byte(main)
	if on {
		rules, err := wafBodyPolicyFileVersion(policy, site.ID, engine.JobID, version)
		if err != nil {
			t.Fatal(err)
		}
		files["etc/panel/waf/body.d/"+site.ID+".conf"] = []byte(rules)
		metadata, err := wafNativeHTTPConfig(cfg, version)
		if err != nil {
			t.Fatal(err)
		}
		files["etc/panel/waf/http.d/20-panel-native-waf.conf"] = []byte(metadata)
		if wafSharedRulesVersion(version) {
			shared, err := wafSharedBodyPolicyFile(engine.JobID)
			if err != nil {
				t.Fatal(err)
			}
			files[strings.TrimPrefix(wafSharedBodyPath, "/")] = []byte(shared)
		}
	}
	v := verifiedSystemBundle{files: files, digest: strings.Repeat("a", 64)}
	for name, data := range files {
		mode := uint32(0640)
		if strings.HasPrefix(name, "etc/panel/sites-enabled/") || name == "etc/nginx/nginx.conf" {
			mode = 0644
		}
		if name == "etc/panel/security-apps/nginx-waf.json" {
			mode = 0600
		}
		v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: name, Mode: mode, Size: int64(len(data)), SHA256: core.Hash(string(data))})
	}
	return v, engine, []core.Site{site}
}

func nativePolicyTargetFixture(t *testing.T) (*Service, recoveryNativeWAFPlan, RecoveryNativeWAFReport, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root native WAF recovery")
	}
	v, engine, sites := nativePolicySourceFixture(t, "block")
	p, err := buildRecoveryNativeWAFPlan(v, engine, sites)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	s := New(Config{SystemRoot: root, SitesDir: filepath.Join(root, "srv/panel/sites"), ConfDir: filepath.Join(root, "etc/panel/sites-enabled"), SecurityDir: filepath.Join(root, "etc/panel/security-apps"), StateDir: filepath.Join(root, "var/lib/panel-executor"), NginxConf: filepath.Join(root, "etc/nginx/nginx.conf")})
	for _, c := range p.Changes {
		path := s.systemPath(c.Path)
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if c.OldExists {
			if err = os.WriteFile(path, c.OldData, c.OldMode); err != nil {
				t.Fatal(err)
			}
			if err = os.Chmod(path, c.OldMode); err != nil {
				t.Fatal(err)
			}
		}
	}
	work := filepath.Join(root, "work")
	if err = os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	report := RecoveryNativeWAFReport{SnapshotSHA256: v.digest, ComponentSHA256: strings.Repeat("b", 64), EngineJobID: engine.JobID, Revision: p.Config.Policy.Revision, Sites: p.Sites, Phase: "preparing"}
	return s, p, report, work
}

func TestRecoveryNativeWAFPlanBindsAllPolicyBlocksAndRejectsDrift(t *testing.T) {
	for _, mode := range []string{"block", "observe", "off"} {
		t.Run(mode, func(t *testing.T) {
			v, engine, sites := nativePolicySourceFixture(t, mode)
			p, err := buildRecoveryNativeWAFPlan(v, engine, sites)
			if err != nil || p.Config.Policy.Revision != 17 || p.Config.BodyLogRotation == nil || p.Config.BodyLogRetention == nil {
				t.Fatal("source policy not retained", err)
			}
			if p.Changes[len(p.Changes)-1].Path != "/etc/panel/security-apps/nginx-waf.json" {
				t.Fatal("manifest not last")
			}
			for _, c := range p.Changes {
				if c.OldExists && strings.Contains(string(c.OldData), wafBodySiteBegin) {
					t.Fatal("baseline still activates body")
				}
			}
		})
	}
	for _, kind := range []string{"engine", "rules", "metadata", "main", "site", "extra-body", "extra-http", "missing-site", "mode"} {
		t.Run(kind, func(t *testing.T) {
			v, engine, sites := nativePolicySourceFixture(t, "block")
			switch kind {
			case "engine":
				engine.JobID = core.ID()
			case "rules":
				v.files["etc/panel/waf/body.d/"+sites[0].ID+".conf"] = []byte("foreign rule")
			case "metadata":
				v.files["etc/panel/waf/http.d/20-panel-native-waf.conf"] = []byte("foreign log")
			case "main":
				v.files["etc/nginx/nginx.conf"] = []byte("events {}\nhttp {}\n")
			case "site":
				name := "etc/panel/sites-enabled/" + sites[0].ID + ".conf"
				v.files[name] = []byte(strings.ReplaceAll(string(v.files[name]), "modsecurity on;", "modsecurity off;"))
			case "extra-body":
				v.files["etc/panel/waf/body.d/"+core.ID()+".conf"] = []byte("foreign")
			case "extra-http":
				v.files["etc/panel/waf/http.d/99-custom.conf"] = []byte("foreign")
			case "missing-site":
				sites = nil
			case "mode":
				for i := range v.manifest.Entries {
					if v.manifest.Entries[i].Path == "etc/nginx/nginx.conf" {
						v.manifest.Entries[i].Mode = 0666
					}
				}
			}
			if _, err := buildRecoveryNativeWAFPlan(v, engine, sites); err == nil {
				t.Fatal("source drift accepted")
			}
		})
	}
}

func TestRecoveryNativeWAFCommitReplayAndFailureCompensation(t *testing.T) {
	s, p, r, work := nativePolicyTargetFixture(t)
	before := append([]wafConfigChange{}, p.Changes...)
	ok := func(context.Context) error { return nil }
	out, err := s.transactRecoveryNativeWAF(context.Background(), p, r, work, ok, ok, ok, nil)
	if err != nil || !out.PolicyRestored || out.Phase != "complete" || out.LogHistoryRestored || out.WholeMachineRestored {
		t.Fatal("native policy commit failed", out, err)
	}
	if !reflect.DeepEqual(before, p.Changes) {
		t.Fatal("binding mutated authenticated plan")
	}
	identities := map[string]os.FileInfo{}
	for _, c := range p.Changes {
		info, err := os.Stat(s.systemPath(c.Path))
		if err != nil {
			t.Fatal(err)
		}
		identities[c.Path] = info
	}
	out, err = s.transactRecoveryNativeWAF(context.Background(), p, r, work, func(context.Context) error { t.Fatal("completed recovery reloaded Nginx"); return nil }, ok, ok, nil)
	if err != nil || !out.PolicyRestored {
		t.Fatal("complete replay failed", err)
	}
	for name, info := range identities {
		after, _ := os.Stat(s.systemPath(name))
		if !os.SameFile(info, after) {
			t.Fatal("complete replay changed inode")
		}
	}
	s, p, r, work = nativePolicyTargetFixture(t)
	compensations := 0
	out, err = s.transactRecoveryNativeWAF(context.Background(), p, r, work, func(context.Context) error { return errors.New("actual health rejected") }, ok, func(context.Context) error { compensations++; return nil }, nil)
	if err == nil || out.Phase != "rolled_back" || out.PolicyRestored || compensations != 1 {
		t.Fatal("health failure was not compensated", out, err)
	}
	for _, c := range p.Changes {
		b, e := backupFile(s.systemPath(c.Path))
		if e != nil || b.existed != c.OldExists || string(b.data) != string(c.OldData) {
			t.Fatal("old policy not restored", c.Path, e)
		}
	}
	if _, err = s.transactRecoveryNativeWAF(context.Background(), p, r, work, ok, ok, ok, nil); err == nil {
		t.Fatal("compensated recovery repeated installation")
	}
}

func TestRecoveryNativeWAFForeignTargetAndReceiptArePreserved(t *testing.T) {
	for _, kind := range []string{"baseline", "extra-http", "extra-site", "completed-edit", "different-source", "foreign-receipt"} {
		t.Run(kind, func(t *testing.T) {
			s, p, r, work := nativePolicyTargetFixture(t)
			ok := func(context.Context) error { return nil }
			if kind == "completed-edit" || kind == "different-source" || kind == "foreign-receipt" {
				if _, err := s.transactRecoveryNativeWAF(context.Background(), p, r, work, ok, ok, ok, nil); err != nil {
					t.Fatal(err)
				}
			}
			var foreign string
			switch kind {
			case "baseline":
				foreign = s.Config.NginxConf
			case "extra-http":
				foreign = s.systemPath("/etc/panel/waf/http.d/99-foreign.conf")
			case "extra-site":
				foreign = filepath.Join(s.Config.ConfDir, core.ID()+".conf")
			case "completed-edit":
				foreign = s.systemPath("/etc/panel/waf/body.d/" + strings.Repeat("1", 32) + ".conf")
			case "different-source":
				r.SnapshotSHA256 = strings.Repeat("c", 64)
			case "foreign-receipt":
				foreign = filepath.Join(work, "native-policy-recovery.json")
			}
			if foreign != "" {
				if err := os.WriteFile(foreign, []byte("foreign-owned-evidence"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.transactRecoveryNativeWAF(context.Background(), p, r, work, func(context.Context) error { t.Fatal("conflict ran native health action"); return nil }, ok, ok, nil); err == nil {
				t.Fatal("unsafe target or receipt accepted")
			}
			if foreign != "" {
				data, err := os.ReadFile(foreign)
				if err != nil || string(data) != "foreign-owned-evidence" {
					t.Fatal("foreign material overwritten", err)
				}
			}
		})
	}
}

func TestRecoveryNativeWAFSIGKILLIsCompensatedOrCommitted(t *testing.T) {
	if root := os.Getenv("PANEL_NATIVE_POLICY_CHILD"); root != "" {
		// The engine fixture is random: child must reconstruct the parent's source.
		raw, err := os.ReadFile(filepath.Join(root, "source.json"))
		if err != nil {
			t.Fatal(err)
		}
		var saved struct {
			Files    map[string][]byte
			Manifest systemBackupManifest
			Engine   wafEngineBuildRecord
			Sites    []core.Site
		}
		if json.Unmarshal(raw, &saved) != nil {
			t.Fatal("child source invalid")
		}
		v := verifiedSystemBundle{files: saved.Files, manifest: saved.Manifest, digest: strings.Repeat("a", 64)}
		engine, sites := saved.Engine, saved.Sites
		p, err := buildRecoveryNativeWAFPlan(v, engine, sites)
		if err != nil {
			t.Fatal(err)
		}
		s := New(Config{SystemRoot: root, SitesDir: filepath.Join(root, "srv/panel/sites"), ConfDir: filepath.Join(root, "etc/panel/sites-enabled"), SecurityDir: filepath.Join(root, "etc/panel/security-apps"), StateDir: filepath.Join(root, "var/lib/panel-executor"), NginxConf: filepath.Join(root, "etc/nginx/nginx.conf")})
		r := RecoveryNativeWAFReport{SnapshotSHA256: v.digest, ComponentSHA256: strings.Repeat("b", 64), EngineJobID: engine.JobID, Revision: 17, Sites: p.Sites, Phase: "preparing"}
		ok := func(context.Context) error { return nil }
		_, err = s.transactRecoveryNativeWAF(context.Background(), p, r, filepath.Join(root, "work"), ok, ok, ok, func(stage string) error {
			if stage == os.Getenv("PANEL_NATIVE_POLICY_KILL") {
				return unix.Kill(os.Getpid(), unix.SIGKILL)
			}
			return nil
		})
		t.Fatal("child was not killed", err)
	}
	for _, cut := range []string{"published-0", "published-3", "committed"} {
		t.Run(cut, func(t *testing.T) {
			s, p, r, work := nativePolicyTargetFixture(t)
			v, _, sites := nativePolicySourceFixture(t, "block")
			engine := wafFixtureReadyRecord()
			engine.JobID = r.EngineJobID
			engine.Prefix = filepath.Join(wafNativeEngines, engine.JobID)
			// Export exactly the parent's authenticated generated bytes and modes.
			v.files = map[string][]byte{}
			v.manifest.Entries = nil
			for _, c := range p.Changes {
				name := strings.TrimPrefix(c.Path, "/")
				v.files[name] = c.NextData
				v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: name, Mode: uint32(c.NextMode)})
			}
			raw, _ := json.Marshal(struct {
				Files    map[string][]byte
				Manifest systemBackupManifest
				Engine   wafEngineBuildRecord
				Sites    []core.Site
			}{v.files, v.manifest, engine, sites})
			if err := os.WriteFile(filepath.Join(s.Config.SystemRoot, "source.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryNativeWAFSIGKILLIsCompensatedOrCommitted$")
			cmd.Env = append(os.Environ(), "PANEL_NATIVE_POLICY_CHILD="+s.Config.SystemRoot, "PANEL_NATIVE_POLICY_ENGINE="+engine.JobID, "PANEL_NATIVE_POLICY_KILL="+cut)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("owned child not SIGKILLed", err, string(out))
			}
			ok := func(context.Context) error { return nil }
			report, err := s.transactRecoveryNativeWAF(context.Background(), p, r, work, ok, ok, ok, nil)
			if cut == "committed" {
				if err != nil || !report.PolicyRestored {
					t.Fatal("committed receipt not completed", report, err)
				}
			} else if err == nil || report.Phase != "rolled_back" || report.PolicyRestored {
				t.Fatal("unfinished native policy falsely applied", report, err)
			}
		})
	}
}
