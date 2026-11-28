//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type hardeningKernel struct {
	values       map[string]string
	applyFailure bool
	verifyWrong  bool
	restoreFail  string
}

func hardeningTestService(t *testing.T) (*Service, *hardeningKernel) {
	t.Helper()
	k := &hardeningKernel{values: make(map[string]string)}
	for key := range hardeningValues("strict") {
		k.values[key] = "0"
	}
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sysctl" || len(args) != 2 {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		switch args[0] {
		case "-n":
			value, ok := k.values[args[1]]
			if !ok {
				t.Fatalf("read outside hardening allowlist: %s", args[1])
			}
			return value, nil
		case "-w":
			key, value, ok := strings.Cut(args[1], "=")
			if _, exists := k.values[key]; !ok || !exists {
				t.Fatalf("write outside hardening allowlist: %s", args[1])
			}
			if key == k.restoreFail {
				return "", errors.New("injected rollback write failure")
			}
			k.values[key] = value
			return "", nil
		case "-p":
			data, err := os.ReadFile(args[1])
			if err != nil {
				return "", err
			}
			writes := 0
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "#") || line == "" {
					continue
				}
				key, value, ok := strings.Cut(line, " = ")
				if _, exists := k.values[key]; !ok || !exists {
					t.Fatalf("invalid sysctl configuration %s", line)
				}
				if key == "kernel.unprivileged_bpf_disabled" && value == "1" {
					t.Fatal("hardening requested irreversible BPF disable")
				}
				k.values[key] = value
				writes++
				if k.applyFailure && writes == 3 {
					return "", errors.New("injected partial sysctl apply failure")
				}
			}
			if k.verifyWrong {
				// The kernel retained the before value of a newly requested key.
				// A third value is an external conflict, tested separately.
				k.values["net.ipv4.conf.all.log_martians"] = "0"
			}
			return "", nil
		}
		t.Fatalf("unexpected sysctl action %s", args[0])
		return "", nil
	})
	s.Config.SystemRoot = t.TempDir()
	s.Config.SecurityDir = s.systemPath("/etc/panel/security-apps")
	return s, k
}

func copyHardeningValues(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func TestHardeningProfileTransitionsRestoreReleasedParameters(t *testing.T) {
	s, k := hardeningTestService(t)
	original := copyHardeningValues(k.values)
	apply := func(profile string, install bool) {
		t.Helper()
		if err := s.applyHardening(context.Background(), map[string]any{"profile": profile}, install, func(string) {}); err != nil {
			t.Fatal(err)
		}
	}
	apply("baseline", true)
	apply("strict", false)
	m, err := s.readSoftwareManifest("system-hardening")
	if err != nil || m.Previous["kernel.unprivileged_bpf_disabled"] != "0" || m.Previous["net.ipv4.conf.all.log_martians"] != "0" || len(m.Previous) != 15 {
		t.Fatalf("new strict parameters did not retain their actual originals: %+v %v", m, err)
	}
	if k.values["kernel.unprivileged_bpf_disabled"] != "2" {
		t.Fatal("strict profile did not use reversible disable")
	}
	apply("baseline", false)
	if k.values["kernel.unprivileged_bpf_disabled"] != "0" || k.values["net.ipv4.conf.all.log_martians"] != "0" {
		t.Fatal("strict parameters remained applied after returning to baseline")
	}
	m, err = s.readSoftwareManifest("system-hardening")
	if err != nil || len(m.Previous) != 13 {
		t.Fatal("released parameters remain owned", err)
	}
	// An administrator may change released parameters. Uninstalling baseline
	// must not overwrite parameters it no longer owns.
	k.values["kernel.unprivileged_bpf_disabled"] = "2"
	k.values["net.ipv4.conf.all.log_martians"] = "1"
	if err = s.uninstallHardening(context.Background(), func(string) {}); err != nil {
		t.Fatal(err)
	}
	original["kernel.unprivileged_bpf_disabled"] = "2"
	original["net.ipv4.conf.all.log_martians"] = "1"
	if !reflect.DeepEqual(k.values, original) {
		t.Fatal("uninstall did not restore originals or overwrote released parameters", k.values)
	}
	if _, err = os.Stat(s.softwareManifestPath("system-hardening")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("uninstalled manifest remains", err)
	}
}

func TestHardeningConfigureFailureRestoresActiveProfile(t *testing.T) {
	for _, failure := range []string{"partial-apply", "verification", "manifest-publish"} {
		t.Run(failure, func(t *testing.T) {
			s, k := hardeningTestService(t)
			if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err != nil {
				t.Fatal(err)
			}
			before := copyHardeningValues(k.values)
			path := s.systemPath("/etc/sysctl.d/99-zz-panel-hardening.conf")
			config, _ := os.ReadFile(path)
			manifest, _ := os.ReadFile(s.softwareManifestPath("system-hardening"))
			manifestDir := s.Config.SecurityDir
			switch failure {
			case "partial-apply":
				k.applyFailure = true
			case "verification":
				k.verifyWrong = true
			case "manifest-publish":
				// Make manifest publication fail after the kernel was changed.
				blocked := filepath.Join(s.Config.SystemRoot, "blocked-manifest-directory")
				if err := os.WriteFile(blocked, []byte("ordinary file"), 0600); err != nil {
					t.Fatal(err)
				}
				originalRun := s.Config.Run
				s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
					out, err := originalRun(ctx, name, args...)
					if args[0] == "-p" {
						s.Config.SecurityDir = blocked
					}
					return out, err
				}
			}
			if err := s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, false, func(string) {}); err == nil {
				t.Fatal("failure reported success")
			}
			s.Config.SecurityDir = manifestDir
			if !reflect.DeepEqual(k.values, before) {
				t.Fatal("failed configure restored installation defaults instead of active baseline", k.values, before)
			}
			afterConfig, _ := os.ReadFile(path)
			afterManifest, _ := os.ReadFile(s.softwareManifestPath("system-hardening"))
			if string(afterConfig) != string(config) || string(afterManifest) != string(manifest) {
				t.Fatal("failed configure changed configuration or manifest")
			}
		})
	}
}

func TestHardeningUninstallFailureKeepsWorkingInstall(t *testing.T) {
	s, k := hardeningTestService(t)
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	before := copyHardeningValues(k.values)
	k.restoreFail = "kernel.kptr_restrict"
	err := s.uninstallHardening(context.Background(), func(string) {})
	if err == nil {
		t.Fatal("uninstall failure was hidden", err)
	}
	if !reflect.DeepEqual(k.values, before) {
		t.Fatal("uninstall failure left a partially restored kernel", k.values)
	}
	if _, err = s.readSoftwareManifest("system-hardening"); err != nil {
		t.Fatal("failed uninstall lost installation record", err)
	}
}

func TestHardeningRejectsUnknownOriginalsAndUnregisteredFiles(t *testing.T) {
	t.Run("legacy-irreversible-BPF", func(t *testing.T) {
		s, k := hardeningTestService(t)
		if err := s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, true, func(string) {}); err != nil {
			t.Fatal(err)
		}
		k.values["kernel.unprivileged_bpf_disabled"] = "1"
		before := copyHardeningValues(k.values)
		path := s.systemPath("/etc/sysctl.d/99-zz-panel-hardening.conf")
		data, _ := os.ReadFile(path)
		if err := s.uninstallHardening(context.Background(), func(string) {}); err == nil || !strings.Contains(err.Error(), "不可撤销") {
			t.Fatal("irreversible old kernel state was not rejected", err)
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(data) || !reflect.DeepEqual(k.values, before) {
			t.Fatal("rejection left partial changes")
		}
	})
	t.Run("incomplete-old-strict", func(t *testing.T) {
		s, k := hardeningTestService(t)
		m := softwareManifest{ID: "system-hardening", Version: "1.0", Settings: map[string]any{"profile": "strict"}, Previous: map[string]string{"kernel.kptr_restrict": "0"}}
		if err := s.writeSoftwareManifest(m); err != nil {
			t.Fatal(err)
		}
		before := copyHardeningValues(k.values)
		if err := s.uninstallHardening(context.Background(), func(string) {}); err == nil || !strings.Contains(err.Error(), "原值记录不完整") {
			t.Fatal("guessed unrecorded originals", err)
		}
		if !reflect.DeepEqual(k.values, before) {
			t.Fatal("rejection changed kernel parameters")
		}
	})
	for _, name := range []string{"99-zz-panel-hardening.conf", "90-panel-hardening.conf"} {
		t.Run(name, func(t *testing.T) {
			s, k := hardeningTestService(t)
			before := copyHardeningValues(k.values)
			path := s.systemPath(filepath.Join("/etc/sysctl.d", name))
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("# existing administrator configuration\n"), 0640); err != nil {
				t.Fatal(err)
			}
			if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err == nil {
				t.Fatal("overwrote an unregistered sysctl file")
			}
			data, _ := os.ReadFile(path)
			if string(data) != "# existing administrator configuration\n" || !reflect.DeepEqual(k.values, before) {
				t.Fatal("rejection changed existing state")
			}
		})
	}
}
