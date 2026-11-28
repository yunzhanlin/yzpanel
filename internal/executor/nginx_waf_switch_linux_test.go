//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestNginxWAFMatchingRecordsBindProgramAndUseRealTimeOrder(t *testing.T) {
	_, g := nginxWAFGuardFixture(t)
	older := g.WAF.NewEngine
	newer := older
	newer.JobID = core.ID()
	newer.Prefix = filepath.Join(wafNativeEngines, newer.JobID)
	older.FinishedAt = "2026-10-07T10:00:00+08:00"
	newer.FinishedAt = "2026-10-07T03:00:00Z"
	building := newer
	building.State = "building"
	got, err := matchingNginxWAFRecords([]wafEngineBuildRecord{older, g.WAF.OldEngine, building, newer}, g.NewID)
	if err != nil || len(got) != 2 || got[0].JobID != newer.JobID {
		t.Fatal("target/time selection failed", got, err)
	}
	for _, kind := range []string{"ABI", "program", "target", "source", "unknown-target"} {
		t.Run(kind, func(t *testing.T) {
			r := newer
			target := g.NewID
			switch kind {
			case "ABI":
				r.ABIValidated = false
			case "program":
				r.NginxBinary = "/tmp/nginx"
			case "target":
				r.NginxReleaseID = "nginx-system"
			case "source":
				r.NginxSHA = ""
			case "unknown-target":
				target = "php-8.4.25"
			}
			matches, err := matchingNginxWAFRecords([]wafEngineBuildRecord{r}, target)
			if err == nil && len(matches) != 0 {
				t.Fatal("invalid engine chosen", kind)
			}
		})
	}
}

func TestNginxWAFPreflightKeepsActiveFilesAndRelativeIncludeDirectory(t *testing.T) {
	for _, kind := range []string{"success", "syntax-failure", "existing-owned", "existing-other", "symlink", "hardlink", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			preview := filepath.Join(filepath.Dir(s.Config.NginxConf), ".panel-nginx-switch-"+g.JobID+".preview")
			var next []byte
			for _, c := range g.WAF.Files.Changes {
				if c.Path == s.Config.NginxConf {
					next = c.NextData
				}
			}
			switch kind {
			case "existing-owned":
				if err := os.WriteFile(preview, next, 0600); err != nil {
					t.Fatal(err)
				}
			case "existing-other":
				if err := os.WriteFile(preview, []byte("operator data"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(s.Config.NginxConf, preview); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.WriteFile(preview, next, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(preview, preview+"-other"); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			s.Config.Run = func(_ context.Context, binary string, args ...string) (string, error) {
				calls++
				if binary != g.WAF.NewEngine.NginxBinary || len(args) != 3 || args[0] != "-t" || args[1] != "-c" || args[2] != preview {
					t.Fatal("unexpected command", binary, args)
				}
				if err := s.nginxWAFFilesMatch(g, false); err != nil {
					t.Fatal("preflight changed active files", err)
				}
				data, err := os.ReadFile(preview)
				if err != nil || !bytes.Equal(data, next) {
					t.Fatal("wrong module preview", err)
				}
				if kind == "syntax-failure" {
					return "", errors.New("ABI test failed")
				}
				return "", nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancelled" {
				cancel()
			}
			err := s.preflightNginxWAFSwitch(ctx, g)
			wantSuccess := kind == "success" || kind == "existing-owned"
			if (err == nil) != wantSuccess {
				t.Fatal("wrong preflight result", kind, err)
			}
			shouldRun := wantSuccess || kind == "syntax-failure"
			if (calls == 1) != shouldRun {
				t.Fatal("unsafe preflight command admission", kind, calls)
			}
			if err := s.nginxWAFFilesMatch(g, false); err != nil {
				t.Fatal("preflight altered original config", err)
			}
			_, statErr := os.Lstat(preview)
			if shouldRun && !os.IsNotExist(statErr) {
				t.Fatal("owned preview was not cleaned", statErr)
			}
			if (kind == "existing-other" || kind == "symlink" || kind == "hardlink") && statErr != nil {
				t.Fatal("foreign evidence removed", statErr)
			}
		})
	}
}

func TestNginxWAFPublishKeepsManifestOldAndSelectorUntilSyntaxPasses(t *testing.T) {
	for _, kind := range []string{"success", "syntax-failure", "external-edit", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			checks := 0
			manifest := s.softwareManifestPath("nginx-waf")
			selector := s.systemPath(nginxActiveFile)
			s.Config.Run = func(_ context.Context, binary string, args ...string) (string, error) {
				checks++
				if binary != g.WAF.NewEngine.NginxBinary || strings.Join(args, " ") != "-t -c "+s.Config.NginxConf {
					t.Fatal("unexpected activation command", binary, args)
				}
				for _, c := range g.WAF.Files.Changes {
					next := c.Path != manifest && c.Path != selector
					if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, next); err != nil || !ok {
						t.Fatal("publication sequence incorrect", c.Path, next, err)
					}
				}
				if kind == "syntax-failure" {
					return "", errors.New("syntax rejected")
				}
				return "", nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancelled" {
				cancel()
			}
			if kind == "external-edit" {
				if err := os.WriteFile(s.Config.NginxConf, []byte("operator edit\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := s.publishNginxWAFFiles(ctx, g)
			if (err == nil) != (kind == "success") {
				t.Fatal("wrong publication result", kind, err)
			}
			if kind == "cancelled" || kind == "external-edit" {
				if checks != 0 {
					t.Fatal("command ran after rejected admission")
				}
				return
			}
			for _, c := range g.WAF.Files.Changes {
				next := c.Path != manifest && (kind == "success" || c.Path != selector)
				if ok, err := s.nginxWAFTransactionService().wafCurrentMatches(c, next); err != nil || !ok {
					t.Fatal("wrong precommit image", c.Path, err)
				}
			}
			if err := s.restoreNginxWAFGuardFiles(g); err != nil {
				t.Fatal("publication not recoverable", err)
			}
		})
	}
}

func TestNginxWAFPublishCrashHelper(t *testing.T) {
	path := os.Getenv("PANEL_QA_NGINX_PUBLISH_CRASH")
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Guard                                                           nginxGuard
		SystemRoot, SecurityDir, SitesDir, ConfDir, StateDir, NginxConf string
	}
	if err = json.Unmarshal(data, &in); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: in.SystemRoot, SecurityDir: in.SecurityDir, SitesDir: in.SitesDir, ConfDir: in.ConfDir, StateDir: in.StateDir, NginxConf: in.NginxConf, Run: func(context.Context, string, ...string) (string, error) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		return "", nil
	}})
	if err = s.publishNginxWAFFiles(context.Background(), in.Guard); err != nil {
		t.Fatal(err)
	}
	t.Fatal("publication did not reach the syntax boundary")
}

func TestNginxWAFPublishRealCrashAtTargetValidationRecoversFromDisk(t *testing.T) {
	s, g := nginxWAFGuardFixture(t)
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	guardPath := filepath.Join(dir, g.JobID+".json")
	data, _ := json.Marshal(g)
	if err := os.WriteFile(guardPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	in := struct {
		Guard                                                           nginxGuard
		SystemRoot, SecurityDir, SitesDir, ConfDir, StateDir, NginxConf string
	}{g, s.Config.SystemRoot, s.Config.SecurityDir, s.Config.SitesDir, s.Config.ConfDir, s.Config.StateDir, s.Config.NginxConf}
	payload := filepath.Join(dir, "child-input")
	data, _ = json.Marshal(in)
	if err := os.WriteFile(payload, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNginxWAFPublishCrashHelper$")
	cmd.Env = append(os.Environ(), "PANEL_QA_NGINX_PUBLISH_CRASH="+payload)
	err := cmd.Run()
	e, ok := err.(*exec.ExitError)
	if !ok || e.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("publisher was not killed at the target-validation boundary", err)
	}
	restored, err := readNginxGuardWithService(s, dir, g.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.restoreNginxWAFGuardFiles(restored); err != nil {
		t.Fatal(err)
	}
	if err = s.nginxWAFFilesMatch(g, false); err != nil {
		t.Fatal(err)
	}
}

func TestNginxSwitchReceiptOnlyCommittedAndContainsNoPolicy(t *testing.T) {
	_, g := nginxWAFGuardFixture(t)
	if r := nginxSwitchReceipt(g); r != nil {
		t.Fatal("pending guard returned success receipt")
	}
	g.State = "committed"
	r := nginxSwitchReceipt(g)
	if r == nil || r.JobID != g.JobID || r.ReleaseID != g.NewID || r.WAFEngineJobID != g.WAF.NewEngine.JobID {
		t.Fatal("receipt lost target binding", r)
	}
	data, _ := json.Marshal(r)
	if bytes.Contains(data, []byte("settings")) || bytes.Contains(data, []byte("/etc/")) {
		t.Fatal("public receipt leaked saved configuration")
	}
}

func TestNginxWAFJointSwitchPreservesPausedPoliciesAndRecoveryMetadata(t *testing.T) {
	for _, mode := range []string{"active-with-originals", "paused-with-originals"} {
		t.Run(mode, func(t *testing.T) {
			s, original := nginxWAFGuardFixture(t)
			manifest, err := s.readSoftwareManifest("nginx-waf")
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := core.DecodeWAFConfig(manifest.Settings)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "paused-with-originals" {
				cfg.Policy.Mode = "off"
				plan, err := s.planWAFConfigurationVersion(cfg, false, manifest.Version)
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
				manifest, err = s.readSoftwareManifest("nginx-waf")
				if err != nil {
					t.Fatal(err)
				}
			}
			manifest.Previous = map[string]string{"managed-source": "original-state"}
			if err := s.writeSoftwareManifest(manifest); err != nil {
				t.Fatal(err)
			}
			cfg.Body.EngineJobID = original.WAF.NewEngine.JobID
			plan, err := s.planWAFConfigurationVersion(cfg, false, manifest.Version)
			if err != nil {
				t.Fatal(err)
			}
			g, err := s.prepareNginxWAFGuard(nginxGuard{JobID: core.ID(), OldID: original.OldID, NewID: original.NewID, State: "pending"}, original.WAF.OldEngine, original.WAF.NewEngine, plan)
			if err != nil {
				t.Fatal("paused/saved policy cannot be moved without weakening it", err)
			}
			for _, c := range g.WAF.Files.Changes {
				if c.Path == s.softwareManifestPath("nginx-waf") {
					var next softwareManifest
					if err := json.Unmarshal(c.NextData, &next); err != nil {
						t.Fatal(err)
					}
					if next.Previous["managed-source"] != "original-state" {
						t.Fatal("existing recovery metadata lost")
					}
				}
			}
			s.Config.Run = func(context.Context, string, ...string) (string, error) { return "", nil }
			if err := s.publishNginxWAFFiles(context.Background(), g); err != nil {
				t.Fatal(err)
			}
			if err := s.restoreNginxWAFGuardFiles(g); err != nil {
				t.Fatal(err)
			}
			if err := s.nginxWAFFilesMatch(g, false); err != nil {
				t.Fatal("paused policy or originals not restored", err)
			}
		})
	}
}
