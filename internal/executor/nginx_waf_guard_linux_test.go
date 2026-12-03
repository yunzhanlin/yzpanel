//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func nginxWAFGuardFixture(t *testing.T) (*Service, nginxGuard) {
	return nginxWAFGuardFixtureVersion(t, core.WAFVersion)
}

func nginxWAFGuardFixtureVersion(t *testing.T, version string) (*Service, nginxGuard) {
	t.Helper()
	s, cfg, _ := wafBodyPlanFixture(t)
	plan, err := s.planWAFConfigurationVersion(cfg, false, version)
	if err != nil {
		t.Fatal(err)
	}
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
	old := wafFixtureReadyRecord()
	old.JobID = cfg.Body.EngineJobID
	old.Prefix = filepath.Join(wafNativeEngines, old.JobID)
	next := wafFixtureReadyRecord()
	release, _ := runtimecatalog.Find("nginx-1.30.4")
	next.NginxReleaseID = release.ID
	next.NginxVersion = release.Version
	next.NginxBinary = release.CLI()
	source, _ := wafNginxBuildSource(release.Version)
	next.SourceSHA = map[string]string{}
	for _, s := range append(wafEngineSources(), source) {
		next.SourceSHA[s.Name] = s.SHA256
	}
	cfg.Body.EngineJobID = next.JobID
	plan, err = s.planWAFConfigurationVersion(cfg, false, version)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.prepareNginxWAFGuard(nginxGuard{JobID: core.ID(), OldID: "nginx-system", NewID: release.ID, State: "pending"}, old, next, plan)
	if err != nil {
		t.Fatal(err)
	}
	return s, g
}

func TestNginxWAFInitialSelectorDirectoryAndUnsafeParents(t *testing.T) {
	for _, kind := range []string{"missing", "existing", "existing0755", "symlink", "writable", "regular-file", "foreign-owner"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "foreign-owner" && os.Geteuid() != 0 {
				t.Skip("requires root to create a foreign-owned directory")
			}
			s, previous := nginxWAFGuardFixture(t)
			selector := s.systemPath(nginxActiveFile)
			directory := filepath.Dir(selector)
			if previous.WAF.Files.Changes[0].OldExists {
				t.Fatal("fresh fixture unexpectedly supplied an old selector")
			}
			plan := append([]wafConfigChange(nil), previous.WAF.Files.Changes[1:]...)
			if err := os.Remove(directory); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "existing", "existing0755", "writable", "foreign-owner":
				if err := os.Mkdir(directory, 0750); err != nil {
					t.Fatal(err)
				}
				if kind == "writable" {
					if err := os.Chmod(directory, 0770); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "existing0755" {
					if err := os.Chmod(directory, 0755); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "foreign-owner" {
					if err := os.Chown(directory, 12345, 12345); err != nil {
						t.Fatal(err)
					}
				}
			case "symlink":
				target := filepath.Join(s.Config.SystemRoot, "unrelated-directory")
				if err := os.Mkdir(target, 0750); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, directory); err != nil {
					t.Fatal(err)
				}
			case "regular-file":
				if err := os.WriteFile(directory, []byte("operator-owned data"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			parentBefore, _ := os.Lstat(directory)
			g, err := s.prepareNginxWAFGuard(nginxGuard{JobID: core.ID(), OldID: previous.OldID, NewID: previous.NewID, State: "pending"}, previous.WAF.OldEngine, previous.WAF.NewEngine, plan)
			if kind == "missing" || kind == "existing" || kind == "existing0755" {
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Lstat(directory)
				if err != nil || !info.IsDir() || g.WAF.Files.Changes[0].OldExists {
					t.Fatal("initial selector parent or missing-file recovery identity incorrect", info, err)
				}
				if kind == "missing" {
					// Mkdir honors the caller's umask. A stricter root caller
					// creates 0700 instead of the service's 0750; both are safe.
					if info.Mode().Perm()&^0750 != 0 || info.Mode().Perm()&0700 != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
						t.Fatal("new selector directory has unsafe permissions or owner", info)
					}
				} else if !os.SameFile(parentBefore, info) || parentBefore.Mode() != info.Mode() {
					t.Fatal("existing safe selector directory was replaced or chmodded", info)
				}
				if err := s.nginxWAFFilesMatch(g, false); err != nil {
					t.Fatal("planning changed active configuration", err)
				}
			} else {
				if err == nil {
					t.Fatal("unsafe selector parent accepted", kind)
				}
				after, err := os.Lstat(directory)
				if err != nil || !os.SameFile(parentBefore, after) || parentBefore.Mode() != after.Mode() || parentBefore.Sys().(*syscall.Stat_t).Uid != after.Sys().(*syscall.Stat_t).Uid {
					t.Fatal("unsafe parent was changed instead of rejected", kind, err)
				}
			}
			for _, c := range plan {
				if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, false); err != nil || !ok {
					t.Fatal("original WAF/site files changed during selector admission", c.Path, err)
				}
			}
		})
	}
}

func TestNginxWAFJointGuardEveryPartialPublicationRestoresExactSet(t *testing.T) {
	_, sample := nginxWAFGuardFixture(t)
	for cut := 0; cut <= len(sample.WAF.Files.Changes); cut++ {
		t.Run(strconv.Itoa(cut), func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			checker := s.nginxWAFTransactionService()
			unchanged := map[string]os.FileInfo{}
			for _, c := range g.WAF.Files.Changes {
				if string(c.OldData) == string(c.NextData) && c.OldExists == c.NextExists && c.OldExists {
					unchanged[c.Path], _ = os.Stat(c.Path)
				}
			}
			for _, c := range g.WAF.Files.Changes[:cut] {
				if string(c.OldData) != string(c.NextData) || c.OldExists != c.NextExists {
					if err := wafApplyChange(c, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := s.restoreNginxWAFGuardFiles(g); err != nil {
				t.Fatal(err)
			}
			for _, c := range g.WAF.Files.Changes {
				if ok, err := checker.wafCurrentMatches(c, false); err != nil || !ok {
					t.Fatal("original bytes, UID/GID, mode or absence lost", c.Path, err)
				}
			}
			for path, before := range unchanged {
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("unchanged protection file unnecessarily replaced", path, err)
				}
			}
			if err := s.restoreNginxWAFGuardFiles(g); err != nil {
				t.Fatal("recovery not idempotent", err)
			}
		})
	}
}

func TestNginxWAFJointGuardRejectsPolicyAndIdentityChanges(t *testing.T) {
	for _, kind := range []string{"format", "transaction-id", "engine-target", "engine-id", "selection", "selector-order", "missing-body", "missing-site", "missing-metadata", "body-policy", "settings-policy", "extra-path", "digest", "owner", "mode", "main-extra", "unrelated-change", "duplicate-path"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			path := s.softwareManifestPath("nginx-waf")
			for i, c := range g.WAF.Files.Changes {
				switch kind {
				case "selection":
					if c.Path == s.systemPath(nginxActiveFile) {
						g.WAF.Files.Changes[i].NextData = []byte(`{"id":"nginx-system"}`)
					}
				case "missing-body":
					if strings.Contains(c.Path, "/body.d/") {
						g.WAF.Files.Changes = append(g.WAF.Files.Changes[:i], g.WAF.Files.Changes[i+1:]...)
						goto mutated
					}
				case "missing-site":
					if filepath.Dir(c.Path) == s.Config.ConfDir {
						g.WAF.Files.Changes = append(g.WAF.Files.Changes[:i], g.WAF.Files.Changes[i+1:]...)
						goto mutated
					}
				case "missing-metadata":
					if strings.HasSuffix(c.Path, "20-panel-native-waf.conf") {
						g.WAF.Files.Changes = append(g.WAF.Files.Changes[:i], g.WAF.Files.Changes[i+1:]...)
						goto mutated
					}
				case "body-policy":
					if strings.Contains(c.Path, "/body.d/") {
						g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# weaker rule\n")...)
					}
				case "settings-policy":
					if c.Path == path {
						var m softwareManifest
						json.Unmarshal(c.NextData, &m)
						cfg, _ := core.DecodeWAFConfig(m.Settings)
						cfg.Policy.Mode = "off"
						m.Settings = core.WAFSettings(cfg)
						g.WAF.Files.Changes[i].NextData, _ = json.Marshal(m)
					}
				case "mode":
					if c.Path == path {
						g.WAF.Files.Changes[i].NextMode = 0644
					}
				case "owner":
					if c.Path == path {
						g.WAF.Files.Changes[i].NextOwner = &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid() + 1)}
					}
				case "main-extra":
					if c.Path == s.Config.NginxConf {
						g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# unsolicited edit\n")...)
					}
				case "unrelated-change":
					if filepath.Dir(c.Path) == s.Config.ConfDir {
						g.WAF.Files.Changes[i].NextData = append(c.NextData, []byte("# disable protection\n")...)
					}
				}
			}
		mutated:
			switch kind {
			case "format":
				g.WAF.Format = 99
			case "transaction-id":
				g.WAF.Files.ID = core.ID()
			case "engine-target":
				g.WAF.NewEngine.NginxReleaseID = "nginx-system"
			case "engine-id":
				g.WAF.NewEngine.JobID = core.ID()
			case "extra-path":
				g.WAF.Files.Changes[0].Path = s.systemPath("/etc/ssh/sshd_config")
			case "duplicate-path":
				g.WAF.Files.Changes = append(g.WAF.Files.Changes, g.WAF.Files.Changes[0])
			case "selector-order":
				g.WAF.Files.Changes[0], g.WAF.Files.Changes[1] = g.WAF.Files.Changes[1], g.WAF.Files.Changes[0]
			}
			// Recompute hashes to prove semantic validation, not only corruption detection.
			g.WAF.Files.Digests = map[string]string{}
			for _, c := range g.WAF.Files.Changes {
				g.WAF.Files.Digests[c.Path+":old"] = core.Hash(string(c.OldData))
				g.WAF.Files.Digests[c.Path+":next"] = core.Hash(string(c.NextData))
			}
			if kind == "digest" {
				for key := range g.WAF.Files.Digests {
					g.WAF.Files.Digests[key] = strings.Repeat("0", 64)
					break
				}
			}
			if err := validateNginxGuard(s, g); err == nil {
				t.Fatal("invalid joint recovery set trusted", kind)
			}
		})
	}
}

func TestNginxWAFJointGuardExternalEditPreservesEntireRecoverySet(t *testing.T) {
	for _, kind := range []string{"data", "mode", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			for _, c := range g.WAF.Files.Changes {
				if err := wafApplyChange(c, true); err != nil {
					t.Fatal(err)
				}
			}
			c := g.WAF.Files.Changes[len(g.WAF.Files.Changes)-1]
			switch kind {
			case "data":
				os.WriteFile(c.Path, []byte("external edit\n"), c.NextMode)
			case "mode":
				os.Chmod(c.Path, 0666)
			case "symlink":
				other := filepath.Join(t.TempDir(), "other")
				os.WriteFile(other, c.NextData, c.NextMode)
				os.Remove(c.Path)
				os.Symlink(other, c.Path)
			case "hardlink":
				os.Link(c.Path, filepath.Join(t.TempDir(), "other"))
			}
			before := map[string]os.FileInfo{}
			for _, c := range g.WAF.Files.Changes {
				before[c.Path], _ = os.Lstat(c.Path)
			}
			if err := s.restoreNginxWAFGuardFiles(g); err == nil {
				t.Fatal("external edit overwritten")
			}
			for path, old := range before {
				current, err := os.Lstat(path)
				if err != nil || !os.SameFile(old, current) {
					t.Fatal("partial rollback happened before full-set validation", path, err)
				}
			}
		})
	}
}

func TestNginxWAFJointGuardCannotExtendOrdinaryWAFSelectorAuthority(t *testing.T) {
	s, g := nginxWAFGuardFixture(t)
	if err := s.wafTransactionContract(g.WAF.Files); err == nil {
		t.Fatal("ordinary WAF accepted Nginx selector")
	}
	if err := s.nginxWAFTransactionService().wafTransactionContract(g.WAF.Files); err != nil {
		t.Fatal(err)
	}
}

func TestNginxWAFJointGuardCrashHelper(t *testing.T) {
	path := os.Getenv("PANEL_QA_JOINT_GUARD")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g nginxGuard
	if err := json.Unmarshal(data, &g); err != nil {
		t.Fatal(err)
	}
	cut, err := strconv.Atoi(os.Getenv("PANEL_QA_JOINT_CUT"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range g.WAF.Files.Changes[:cut] {
		if err := wafApplyChange(c, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
}

func TestNginxWAFJointGuardRealProcessDeathKeepsRecoverableBytes(t *testing.T) {
	s, g := nginxWAFGuardFixture(t)
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, g.JobID+".json")
	data, _ := json.Marshal(g)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	// Kill after selector publication plus a policy/config file. Recovery runs
	// in the parent process from the original durable bytes, not a child defer.
	cmd := exec.Command(os.Args[0], "-test.run=^TestNginxWAFJointGuardCrashHelper$")
	cmd.Env = append(os.Environ(), "PANEL_QA_JOINT_GUARD="+path, "PANEL_QA_JOINT_CUT=3")
	err := cmd.Run()
	e, ok := err.(*exec.ExitError)
	if !ok || e.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("child was not killed at the publication boundary", err)
	}
	g, err = readNginxGuardWithService(s, dir, g.JobID)
	if err != nil {
		t.Fatal("durable guard not readable after actual process death", err)
	}
	if err := s.restoreNginxWAFGuardFiles(g); err != nil {
		t.Fatal(err)
	}
	for _, c := range g.WAF.Files.Changes {
		if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, false); err != nil || !ok {
			t.Fatal("process death lost original state", c.Path, err)
		}
	}
}

func TestNginxWAFJointGuardPrivateReaderRejectsAmbiguousOrLinkedRecords(t *testing.T) {
	for _, kind := range []string{"valid", "unknown-field", "trailing", "hardlink", "symlink", "public-mode", "wrong-id", "legacy-extra-space"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			dir := filepath.Join(s.Config.StateDir, "nginx-switches")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, g.JobID+".json")
			data, _ := json.Marshal(g)
			switch kind {
			case "unknown-field":
				data = append(append(data[:len(data)-1], []byte(`,"unexpected":true`)...), '}')
			case "trailing":
				data = append(data, []byte(` {}`)...)
			case "wrong-id":
				other := g
				other.JobID = core.ID()
				data, _ = json.Marshal(other)
			case "legacy-extra-space":
				legacy := g
				legacy.WAF = nil
				data, _ = json.Marshal(legacy)
				data = append(data, []byte(strings.Repeat(" ", 4097))...)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "hardlink":
				if err := os.Link(path, filepath.Join(dir, "extra")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+"-real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+"-real", path); err != nil {
					t.Fatal(err)
				}
			case "public-mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := readNginxGuardWithService(s, dir, g.JobID)
			if (err == nil) != (kind == "valid") {
				t.Fatal("private reader accepted/rejected wrong record", kind, err)
			}
		})
	}
}

func TestNginxWAFClosedGuardRetainsReviewedYZ2Evidence(t *testing.T) {
	s, guard := nginxWAFGuardFixture(t)
	for _, engine := range []*wafEngineBuildRecord{&guard.WAF.OldEngine, &guard.WAF.NewEngine} {
		engine.Engine = "3.0.17-yz2"
		engine.AssetSHA = wafEngineYZ2AssetPins()
		delete(engine.SourceSHA, "nginx-yajl")
		if err := wafBuildRecordContract(*engine); err == nil {
			t.Fatal("the historical engine must not pass the live engine contract")
		}
	}

	for i := range guard.WAF.Files.Changes {
		change := &guard.WAF.Files.Changes[i]
		if change.Path != s.systemPath(wafSharedBodyPath) && !strings.Contains(change.Path, "/body.d/") {
			continue
		}
		from := []byte("# managed native WAF engine 3.0.17-yz4 / connector ")
		to := []byte("# managed native WAF engine 3.0.17-yz2 / connector ")
		change.OldData = bytes.Replace(change.OldData, from, to, 1)
		change.NextData = bytes.Replace(change.NextData, from, to, 1)
		guard.WAF.Files.Digests[change.Path+":old"] = core.Hash(string(change.OldData))
		guard.WAF.Files.Digests[change.Path+":next"] = core.Hash(string(change.NextData))
	}
	for _, state := range []string{"committed", "rolled_back", "aborted"} {
		guard.State = state
		if err := validateNginxGuard(s, guard); err != nil {
			t.Fatalf("historical %s guard: %v", state, err)
		}
		if !wafGuardPreCountryInstance(guard, "2.6.0", "2.6.0") ||
			wafGuardPreCountryInstance(guard, "2.5.2", "2.6.0") {
			t.Fatal("only an unchanged, closed legacy release can omit the original country instance")
		}
	}
	guard.State = "pending"
	if err := validateNginxGuard(s, guard); err == nil || wafGuardPreCountryInstance(guard, "2.6.0", "2.6.0") {
		t.Fatal("pending recovery must still require the current engine and country instance")
	}
	guard.State = "committed"
	current := guard
	modern := *guard.WAF
	modern.NewEngine = wafFixtureReadyRecord()
	current.WAF = &modern
	if wafGuardPreCountryInstance(current, "2.6.0", "2.6.0") {
		t.Fatal("current engine records must not omit the country instance")
	}
	guard.WAF.OldEngine.AssetSHA["modsecurity-NOTICES.txt"] = strings.Repeat("0", 64)
	if err := validateNginxGuard(s, guard); err == nil {
		t.Fatal("changed historical asset was accepted")
	}
}
