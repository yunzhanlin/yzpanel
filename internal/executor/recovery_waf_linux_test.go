//go:build linux

package executor

import (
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

	"golang.org/x/sys/unix"
)

func recoveryWAFFixture(t *testing.T) (*Service, recoveryWAFPlan, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Root WAF recovery")
	}
	s := wafPolicyFixture(t)
	cfg := core.DefaultWAFConfig()
	cfg.Policy.Revision = 12
	h, v := renderWAFPolicy(cfg)
	m, _ := json.Marshal(softwareManifest{ID: "nginx-waf", Version: core.WAFVersion, Settings: core.WAFSettings(cfg), InstalledAt: "2026-10-13T00:00:00Z"})
	p := recoveryWAFPlan{Config: cfg, Images: []securityFileImage{securityTarget([]byte(h), 0640), securityTarget([]byte(v), 0640), securityTarget(m, 0600)}}
	w := filepath.Join(t.TempDir(), "work")
	if err := os.Mkdir(w, 0700); err != nil {
		t.Fatal(err)
	}
	return s, p, w
}

func TestRecoveryWAFCommitKeepsSourceRevisionAndReadOnlyReplay(t *testing.T) {
	s, p, w := recoveryWAFFixture(t)
	calls := 0
	health := func(context.Context) error { calls++; return nil }
	verify := func(context.Context) error { return nil }
	r, err := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("a", 64), w, health, verify, nil)
	if err != nil || !r.WAFRestored || r.Phase != "complete" || r.Revision != 12 || r.WholeMachineRestored || calls != 1 {
		t.Fatal(r, err)
	}
	files := map[string]os.FileInfo{}
	for _, name := range s.recoveryWAFPaths() {
		files[name], err = os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err = s.transactRecoveryWAF(context.Background(), p, strings.Repeat("a", 64), w, func(context.Context) error { t.Fatal("completed recovery must not reload"); return nil }, verify, nil)
	if err != nil || !r.WAFRestored {
		t.Fatal(r, err)
	}
	for name, before := range files {
		after, _ := os.Stat(name)
		if !os.SameFile(before, after) {
			t.Fatal("replay replaced file")
		}
	}
}

func TestRecoveryWAFHealthFailureCompensatesAndRefusesRepeat(t *testing.T) {
	s, p, w := recoveryWAFFixture(t)
	failure := errors.New("forced reload failure")
	r, err := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("b", 64), w, func(context.Context) error { return failure }, func(context.Context) error { return nil }, nil)
	if err == nil || r.Phase != "rolled_back" || r.WAFRestored {
		t.Fatal(r, err)
	}
	for _, name := range s.recoveryWAFPaths() {
		if _, e := os.Lstat(name); !os.IsNotExist(e) {
			t.Fatal("failed WAF file retained live")
		}
	}
	if _, err = s.transactRecoveryWAF(context.Background(), p, strings.Repeat("b", 64), w, func(context.Context) error { return nil }, func(context.Context) error { return nil }, nil); err == nil {
		t.Fatal("compensated operation silently installed again")
	}
}

func TestRecoveryWAFForeignOrChangedFilesPreserved(t *testing.T) {
	for _, kind := range []string{"foreign", "changed", "replaced", "directory"} {
		t.Run(kind, func(t *testing.T) {
			s, p, w := recoveryWAFFixture(t)
			paths := s.recoveryWAFPaths()
			if kind != "foreign" {
				if _, e := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("c", 64), w, func(context.Context) error { return nil }, func(context.Context) error { return nil }, nil); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.MkdirAll(filepath.Dir(paths[0]), 0700); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "foreign", "changed":
				if e := os.WriteFile(paths[0], []byte("externally edited WAF"), 0640); e != nil {
					t.Fatal(e)
				}
			case "replaced":
				if e := os.Rename(paths[0], paths[0]+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(paths[0], p.Images[0].Data, 0640); e != nil {
					t.Fatal(e)
				}
				os.Chmod(paths[0], 0640)
			case "directory":
				if e := os.Rename(filepath.Dir(paths[0]), filepath.Dir(paths[0])+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(filepath.Dir(paths[0]), 0700); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("c", 64), w, func(context.Context) error { t.Fatal("unknown change must refuse before commands"); return nil }, func(context.Context) error { t.Fatal("unknown change must refuse before commands"); return nil }, nil); e == nil {
				t.Fatal("changed WAF accepted")
			}
		})
	}
}

func TestRecoveryWAFSIGKILLResumesSameWorkspace(t *testing.T) {
	if root := os.Getenv("PANEL_WAF_RECOVERY_CHILD"); root != "" {
		cfg := core.DefaultWAFConfig()
		cfg.Policy.Revision = 12
		h, v := renderWAFPolicy(cfg)
		m, _ := json.Marshal(softwareManifest{ID: "nginx-waf", Version: core.WAFVersion, Settings: core.WAFSettings(cfg), InstalledAt: "2026-10-13T00:00:00Z"})
		s := New(Config{SystemRoot: root, SecurityDir: filepath.Join(root, "security")})
		p := recoveryWAFPlan{Config: cfg, Images: []securityFileImage{securityTarget([]byte(h), 0640), securityTarget([]byte(v), 0640), securityTarget(m, 0600)}}
		_, e := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("d", 64), os.Getenv("PANEL_WAF_RECOVERY_WORK"), func(context.Context) error { return nil }, func(context.Context) error { return nil }, func(stage string) error {
			if stage == os.Getenv("PANEL_WAF_RECOVERY_KILL") {
				return unix.Kill(os.Getpid(), unix.SIGKILL)
			}
			return nil
		})
		t.Fatal("child must be killed", e)
	}
	for _, stage := range []string{"published-0", "published-1", "published-2"} {
		t.Run(stage, func(t *testing.T) {
			s, p, w := recoveryWAFFixture(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryWAFSIGKILLResumesSameWorkspace$")
			cmd.Env = append(os.Environ(), "PANEL_WAF_RECOVERY_CHILD="+s.Config.SystemRoot, "PANEL_WAF_RECOVERY_WORK="+w, "PANEL_WAF_RECOVERY_KILL="+stage)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("child not killed", err, string(out))
			}
			r, e := s.transactRecoveryWAF(context.Background(), p, strings.Repeat("d", 64), w, func(context.Context) error { return nil }, func(context.Context) error { return nil }, nil)
			if e != nil || !r.WAFRestored {
				t.Fatal("same transaction resume", r, e)
			}
		})
	}
}
