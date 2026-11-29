//go:build linux

package executor

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestIntrusionIdleSocketPreparesOnlySSHRuntime(t *testing.T) {
	s, m := intrusionTestService(t)
	m.sshRuntimeMissing, m.socketState = true, "active"
	m.socketRows = "[::]:22 Stream ssh.socket ssh.service"
	m.listeners = "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))"
	if err := os.Mkdir(s.systemPath("/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(2), true, func(string) {}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(s.systemPath("/run/sshd"))
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o755 {
		t.Fatal("SSH runtime not safely prepared", st, err)
	}
	if err := s.verifyIntrusionPorts(context.Background(), []int{22}, s.intrusionJailPath(intrusionJailFile)); err != nil {
		t.Fatal("prepared idle socket failed verification", err)
	}
}

func TestIntrusionRuntimePrerequisiteRefusesInactiveSocket(t *testing.T) {
	for _, state := range []string{"inactive", "failed", "unknown"} {
		t.Run(state, func(t *testing.T) {
			s, m := intrusionTestService(t)
			m.sshRuntimeMissing, m.socketState = true, state
			if err := os.Mkdir(s.systemPath("/run"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := s.applyIntrusion(context.Background(), intrusionFixtureSettings(2), true, func(string) {}); err == nil || m.mutations != 0 {
				t.Fatal("inactive socket received a mutation", err, m.mutations)
			}
			if _, err := os.Lstat(s.systemPath("/run/sshd")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("inactive socket runtime created", err)
			}
		})
	}
}

func TestIntrusionUnrelatedSSHErrorDoesNotPrepareRuntime(t *testing.T) {
	s := testService(t, func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sshd" || !reflect.DeepEqual(args, []string{"-T"}) {
			t.Fatal("unrelated error triggered another command", name, args)
		}
		return "", errors.New("unknown configuration option")
	})
	s.Config.SystemRoot = t.TempDir()
	if _, err := s.sshEffectiveConfiguration(context.Background()); err == nil {
		t.Fatal("unrelated SSH configuration failure accepted")
	}
	if _, err := os.Lstat(s.systemPath("/run")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unrelated failure prepared runtime", err)
	}
}

func TestSocketRuntimeRefusesUnsafePaths(t *testing.T) {
	for _, kind := range []string{"missing-parent", "parent-file", "parent-link", "parent-writable", "parent-nonroot", "child-file", "child-link", "child-writable", "child-nonroot"} {
		t.Run(kind, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("Root ownership boundary requires isolated root runner")
			}
			base := t.TempDir()
			parent := filepath.Join(base, "run")
			outside := t.TempDir()
			if kind == "parent-file" {
				os.WriteFile(parent, []byte("foreign"), 0o600)
			} else if kind == "parent-link" {
				os.Symlink(outside, parent)
			} else if kind != "missing-parent" {
				os.Mkdir(parent, 0o755)
			}
			switch kind {
			case "parent-writable":
				os.Chmod(parent, 0o777)
			case "parent-nonroot":
				if err := os.Chown(parent, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "child-file":
				os.WriteFile(filepath.Join(parent, "sshd"), []byte("foreign"), 0o600)
			case "child-link":
				os.Symlink(outside, filepath.Join(parent, "sshd"))
			case "child-writable", "child-nonroot":
				child := filepath.Join(parent, "sshd")
				os.Mkdir(child, 0o755)
				if kind == "child-writable" {
					os.Chmod(child, 0o777)
				} else if err := os.Chown(child, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			if err := prepareSocketSSHRuntime(parent); err == nil {
				t.Fatal("unsafe runtime accepted")
			}
			if children, err := os.ReadDir(outside); err != nil || len(children) != 0 {
				t.Fatal("foreign directory was modified", err)
			}
			if kind == "parent-file" || kind == "child-file" {
				file := parent
				if kind == "child-file" {
					file = filepath.Join(parent, "sshd")
				}
				data, err := os.ReadFile(file)
				if err != nil || string(data) != "foreign" {
					t.Fatal("foreign file replaced", err)
				}
			}
		})
	}
}

func TestSocketRuntimePreservesExistingPrivateDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root ownership boundary requires isolated root runner")
	}
	parent := t.TempDir()
	child := filepath.Join(parent, "sshd")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(child, "original")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(child)
	if err := prepareSocketSSHRuntime(parent); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(child)
	data, err := os.ReadFile(marker)
	if !os.SameFile(before, after) || after.Mode().Perm() != 0o700 || err != nil || string(data) != "keep" {
		t.Fatal("existing runtime changed", err)
	}
}

func TestSSHStatusUsesVerifiedSocketReadiness(t *testing.T) {
	for _, kind := range []string{"matching", "mismatched-port", "foreign-service"} {
		t.Run(kind, func(t *testing.T) {
			s, m := intrusionTestService(t)
			m.socketState = "active"
			m.socketRows = "[::]:22 Stream ssh.socket ssh.service"
			m.listeners = "LISTEN 0 128 [::]:22 [::]:* users:((\"systemd\",pid=1,fd=4))"
			if kind == "mismatched-port" {
				m.socketRows = "[::]:2882 Stream ssh.socket ssh.service"
				m.listeners = strings.ReplaceAll(m.listeners, ":22", ":2882")
			}
			if kind == "foreign-service" {
				m.socketRows = "[::]:22 Stream ssh.socket nginx.service"
			}
			original := s.Config.Run
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/systemctl" && len(args) == 3 && args[1] == "--quiet" {
					if args[2] == "ssh.service" {
						return "", errors.New("inactive/disabled")
					}
					if args[0] == "is-enabled" && args[2] == "ssh.socket" {
						return "", nil
					}
				}
				return original(ctx, name, args...)
			}
			status, err := s.sshStatus(context.Background())
			valid := kind == "matching"
			if err != nil || status.Active != valid || status.Enabled != valid || m.mutations != 0 {
				t.Fatal("incorrect socket readiness", status, err, m.mutations)
			}
		})
	}
}

func TestSocketRuntimeReaderDelegationBoundaries(t *testing.T) {
	for _, kind := range []string{"writable", "permission-denied", "unsafe-parent", "readonly-host", "helper-failed", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			parent := "/run"
			ctx := context.Background()
			errCreate := error(nil)
			errRun := error(nil)
			calls := 0
			switch kind {
			case "permission-denied":
				errCreate = unix.EACCES
			case "unsafe-parent":
				parent = t.TempDir()
				errCreate = unix.EROFS
			case "readonly-host":
				errCreate = unix.EROFS
			case "helper-failed":
				errCreate = unix.EROFS
				errRun = errors.New("unit already exists")
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				errCreate = unix.EROFS
				errRun = context.Canceled
			}
			run := func(gotCtx context.Context, name string, args ...string) (string, error) {
				calls++
				if gotCtx != ctx || name != "/usr/bin/systemd-run" || !reflect.DeepEqual(args, sshRuntimePreparationArgs()) {
					t.Fatal("helper command escaped fixed input", name, args)
				}
				return "", errRun
			}
			actual := prepareSocketSSHRuntimeForReader(ctx, run, parent, func(got string) error {
				if got != parent {
					t.Fatal(got)
				}
				return errCreate
			})
			delegated := kind == "readonly-host" || kind == "helper-failed" || kind == "cancelled"
			wantCalls := 0
			wantError := errCreate
			if delegated {
				wantCalls = 1
				wantError = errRun
			}
			if calls != wantCalls || !errors.Is(actual, wantError) {
				t.Fatal("incorrect delegation or result", calls, actual, wantCalls, wantError)
			}
		})
	}
}

func TestSocketRuntimeStandaloneRechecksSocket(t *testing.T) {
	for _, kind := range []string{"active", "inactive", "active-read-error"} {
		t.Run(kind, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("Root ownership boundary requires isolated root runner")
			}
			parent := t.TempDir()
			calls := 0
			run := func(_ context.Context, name string, args ...string) (string, error) {
				calls++
				if name != "/usr/bin/systemctl" || !reflect.DeepEqual(args, []string{"is-active", "ssh.socket"}) {
					t.Fatal(name, args)
				}
				if kind == "inactive" {
					return "inactive", nil
				}
				if kind == "active-read-error" {
					return "active", errors.New("unconfirmed")
				}
				return "active", nil
			}
			err := prepareSSHSocketRuntimeStandalone(context.Background(), run, parent)
			if calls != 1 {
				t.Fatal(calls)
			}
			_, statErr := os.Lstat(filepath.Join(parent, "sshd"))
			if kind == "active" {
				if err != nil || statErr != nil {
					t.Fatal(err, statErr)
				}
			} else if err == nil || !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("unconfirmed socket prepared runtime", err, statErr)
			}
		})
	}
}
