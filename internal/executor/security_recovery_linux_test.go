//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func interruptSecurityWriter(t *testing.T, run func()) {
	t.Helper()
	defer func() {
		if recover() != "lost-security-writer" {
			t.Fatal("writer did not reach the destructive boundary")
		}
	}()
	run()
}
func recoverTestSecurity(t *testing.T, s *Service) error {
	t.Helper()
	tx, err := s.lockSecurityRecovery(false)
	if err != nil {
		return err
	}
	defer tx.close()
	return tx.recover(context.Background())
}
func securityTestReceipt(t *testing.T, s *Service) securityReceipt {
	t.Helper()
	r, err := s.securityRecoveryRoot(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	j, err := readSecurityReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestSecurityRecoveryHardeningLostWriterAndRetry(t *testing.T) {
	s, kernel := hardeningTestService(t)
	original := copyHardeningValues(kernel.values)
	command := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := command(ctx, name, args...)
		if args[0] == "-p" {
			panic("lost-security-writer")
		}
		return out, err
	}
	interruptSecurityWriter(t, func() {
		_ = s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, true, func(string) {})
	})
	before := securityTestReceipt(t, s)
	if before.Phase != "prepared" || len(before.KernelBefore) != 15 {
		t.Fatal("original values were not durable before sysctl", before)
	}
	s.Config.Run = command
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err == nil || !strings.Contains(err.Error(), "尚待") {
		t.Fatal("new operation overwrote an unfinished receipt", err)
	}
	kernel.restoreFail = "kernel.kptr_restrict"
	if err := recoverTestSecurity(t, s); err == nil {
		t.Fatal("failed compensation reported restored")
	}
	if j := securityTestReceipt(t, s); j.ID != before.ID || j.Phase != "prepared" {
		t.Fatal("failed recovery discarded the original identity", j)
	}
	kernel.restoreFail = ""
	if err := recoverTestSecurity(t, s); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kernel.values, original) {
		t.Fatal("original kernel state was not recovered")
	}
	if j := securityTestReceipt(t, s); j.ID != before.ID || j.Phase != "restored" {
		t.Fatal("retry replayed the mutation instead of recording recovery", j)
	}
	for _, path := range s.securityPaths("system-hardening") {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed first install left managed configuration", path, err)
		}
	}
}

func TestSecurityRecoveryIntrusionOriginalServiceIntents(t *testing.T) {
	for _, active := range []string{"active", "inactive"} {
		for _, enabled := range []string{"enabled", "disabled"} {
			t.Run(active+"-"+enabled, func(t *testing.T) {
				s, m := intrusionTestService(t)
				m.active, m.enabled = active, enabled
				original := s.Config.Run
				interrupted := false
				s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
					out, err := original(ctx, name, args...)
					if name == "/usr/bin/systemctl" && args[0] == "restart" && !interrupted {
						interrupted = true
						panic("lost-security-writer")
					}
					return out, err
				}
				interruptSecurityWriter(t, func() { _ = s.applyIntrusion(context.Background(), intrusionFixtureSettings(3), true, func(string) {}) })
				s.Config.Run = original
				id := securityTestReceipt(t, s).ID
				if active == "active" {
					m.failRollback = true
					if err := recoverTestSecurity(t, s); err == nil {
						t.Fatal("restart failure was hidden")
					}
					if j := securityTestReceipt(t, s); j.Phase != "prepared" || j.ID != id {
						t.Fatal("recovery failure lost receipt")
					}
					m.failRollback = false
				}
				if err := recoverTestSecurity(t, s); err != nil {
					t.Fatal(err)
				}
				if m.active != active || m.enabled != enabled {
					t.Fatal("original intent not restored", m)
				}
				base, err := os.ReadFile(s.intrusionJailPath("panel-sshd.local"))
				if err != nil || string(base) != "[sshd]\nport = 22\n" {
					t.Fatal("other jail changed", err)
				}
				if j := securityTestReceipt(t, s); j.ID != id || j.Phase != "restored" {
					t.Fatal("independent recovery changed identity")
				}
			})
		}
	}
}

func interruptedHardeningFixture(t *testing.T) (*Service, *hardeningKernel) {
	t.Helper()
	s, k := hardeningTestService(t)
	original := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := original(ctx, name, args...)
		if args[0] == "-p" {
			panic("lost-security-writer")
		}
		return out, err
	}
	interruptSecurityWriter(t, func() {
		_ = s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, true, func(string) {})
	})
	s.Config.Run = original
	return s, k
}
func TestSecurityRecoveryConflictRefusesAllCompensation(t *testing.T) {
	for _, fault := range []string{"foreign-file", "foreign-kernel", "file-symlink", "file-hardlink", "file-writable", "file-owner", "journal-corrupt", "journal-writable", "journal-symlink", "directory-writable"} {
		t.Run(fault, func(t *testing.T) {
			s, k := interruptedHardeningFixture(t)
			config := s.securityPaths("system-hardening")[0]
			journal := filepath.Join(s.Config.StateDir, "security-recovery", "journal.json")
			switch fault {
			case "foreign-file":
				if err := os.WriteFile(config, []byte("operator configuration\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "foreign-kernel":
				k.values["kernel.kptr_restrict"] = "3"
			case "file-symlink":
				if err := os.Remove(config); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(journal, config); err != nil {
					t.Fatal(err)
				}
			case "file-hardlink":
				if err := os.Link(config, filepath.Join(s.Config.SystemRoot, "other-link")); err != nil {
					t.Fatal(err)
				}
			case "file-writable":
				if err := os.Chmod(config, 0666); err != nil {
					t.Fatal(err)
				}
			case "file-owner":
				if err := os.Chown(config, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "journal-corrupt":
				if err := os.WriteFile(journal, []byte(`{"receipt":{},"sha256":"foreign"}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "journal-writable":
				if err := os.Chmod(journal, 0666); err != nil {
					t.Fatal(err)
				}
			case "journal-symlink":
				if err := os.Remove(journal); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(config, journal); err != nil {
					t.Fatal(err)
				}
			case "directory-writable":
				if err := os.Chmod(filepath.Dir(journal), 0777); err != nil {
					t.Fatal(err)
				}
			}
			before := copyHardeningValues(k.values)
			data, _ := os.ReadFile(config)
			if err := recoverTestSecurity(t, s); err == nil {
				t.Fatal("unsafe recovery was accepted")
			}
			after, _ := os.ReadFile(config)
			if !reflect.DeepEqual(before, k.values) || string(data) != string(after) {
				t.Fatal("conflict caused partial compensation")
			}
		})
	}
}
func TestSecurityRecoveryLockAndCommittedDecision(t *testing.T) {
	s, k := hardeningTestService(t)
	tx, err := s.lockSecurityRecovery(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.lockSecurityRecovery(false); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal("independent worker overlapped an active writer", err)
	}
	tx.close()
	if err = s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	j := securityTestReceipt(t, s)
	if j.Phase != "committed" {
		t.Fatal("successful mutation lacked durable decision")
	}
	k.values["kernel.kptr_restrict"] = "3"
	if err = recoverTestSecurity(t, s); err != nil {
		t.Fatal("terminal decision tried to inspect or revert later writes", err)
	}
	if k.values["kernel.kptr_restrict"] != "3" {
		t.Fatal("recovery overwrote a later operator change")
	}
}

func TestSecurityRecoveryForeignManifestDoesNotChangeService(t *testing.T) {
	s, m := intrusionTestService(t)
	m.active, m.enabled = "inactive", "disabled"
	original := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := original(ctx, name, args...)
		if name == "/usr/bin/systemctl" && args[0] == "restart" {
			panic("lost-security-writer")
		}
		return out, err
	}
	interruptSecurityWriter(t, func() { _ = s.applyIntrusion(context.Background(), intrusionFixtureSettings(3), true, func(string) {}) })
	s.Config.Run = original
	path := s.softwareManifestPath("intrusion-prevention")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	mutations := m.mutations
	if err := recoverTestSecurity(t, s); err == nil {
		t.Fatal("foreign manifest directory was overwritten")
	}
	if m.mutations != mutations || m.active != "active" || m.enabled != "enabled" {
		t.Fatal("a file conflict changed the shared service")
	}
	if j := securityTestReceipt(t, s); j.Phase != "prepared" {
		t.Fatal("conflict discarded original receipt")
	}
}

func TestSecurityRecoveryHistoryAndIrreversibleTarget(t *testing.T) {
	s, k := hardeningTestService(t)
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "baseline"}, true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	first := securityTestReceipt(t, s)
	if err := s.applyHardening(context.Background(), map[string]any{"profile": "strict"}, false, func(string) {}); err != nil {
		t.Fatal(err)
	}
	second := securityTestReceipt(t, s)
	if first.ID == second.ID {
		t.Fatal("separate mutations reused recovery identity")
	}
	if _, err := os.Stat(filepath.Join(s.Config.StateDir, "security-recovery", first.ID+".json")); err != nil {
		t.Fatal("previous durable decision was replaced", err)
	}
	before := copyHardeningValues(k.values)
	if err := irreversibleHardeningChange(before, map[string]string{"kernel.unprivileged_bpf_disabled": "1"}); err == nil {
		t.Fatal("restoration can irreversibly disable BPF")
	}
}
