//go:build linux

package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Private real files/flocks/processes only. Fake installed bytes are hashed,
// never executed; no service or host SSH configuration is changed.
func maintenanceFixture(t *testing.T) (*Service, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned private maintenance files")
	}
	base := "/var/lib/panel-maintenance-tests"
	if e := os.MkdirAll(base, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.MkdirTemp(base, "case-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	for _, d := range []string{"var/lib/panel-executor", "var/lib/panel-installer", "opt/panel/releases/0.1.0-dev.632/bin"} {
		if e := os.MkdirAll(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	program := filepath.Join(root, "opt/panel/releases/0.1.0-dev.632/bin/panel-executor")
	raw := []byte("private fixture bytes, not an executable\n")
	putMaintenance(t, program, raw, 0755)
	sum := sha256.Sum256(raw)
	putMaintenance(t, filepath.Join(filepath.Dir(filepath.Dir(program)), "SHA256SUMS"), []byte(hex.EncodeToString(sum[:])+"  bin/panel-executor\n"), 0644)
	putMaintenance(t, filepath.Join(root, "opt/panel/releases/.release.lock"), nil, 0600)
	if e := os.Symlink(filepath.Dir(filepath.Dir(program)), filepath.Join(root, "opt/panel/current")); e != nil {
		t.Fatal(e)
	}
	return New(Config{SystemRoot: root, StateDir: filepath.Join(root, "var/lib/panel-executor")}), program
}

func putMaintenance(t *testing.T, p string, b []byte, mode os.FileMode) {
	t.Helper()
	if e := os.WriteFile(p, b, mode); e != nil {
		t.Fatal(e)
	}
}

func TestControlMaintenanceSubprocess(t *testing.T) {
	mode, root := os.Getenv("PANEL_M332_TEST_MODE"), os.Getenv("PANEL_M332_TEST_ROOT")
	if mode == "" {
		t.Skip("private child helper, not an acceptance case")
	}
	if os.Geteuid() != 0 || !strings.HasPrefix(root, "/var/lib/panel-maintenance-tests/case-") || filepath.Clean(root) != root {
		t.Fatal("private child root")
	}
	s := New(Config{SystemRoot: root, StateDir: filepath.Join(root, "var/lib/panel-executor")})
	var f *os.File
	var e error
	switch mode {
	case "maintenance", "retained":
		f, e = s.controlMaintenanceLease()
	case "release":
		f, _, e = installedExecutorLeaseAt(root, filepath.Join(root, "opt/panel/current/bin/panel-executor"))
	default:
		t.Fatal("private child mode")
	}
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if mode == "retained" {
		g, e := s.armRecoveryActiveGuard(strings.Repeat("a", 32), strings.Repeat("b", 64))
		if e != nil {
			t.Fatal(e)
		}
		defer g.close()
	}
	fmt.Println("LEASE_READY")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

type maintenanceChild struct {
	cmd      *exec.Cmd
	input    io.WriteCloser
	finished bool
}

func startMaintenanceChild(t *testing.T, cmd *exec.Cmd) *maintenanceChild {
	t.Helper()
	input, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	output, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	c := &maintenanceChild{cmd: cmd, input: input}
	t.Cleanup(func() {
		if !c.finished {
			_ = input.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(output).ReadString('\n')
		ready <- line
		_, _ = io.Copy(io.Discard, output)
	}()
	select {
	case line := <-ready:
		if line != "LEASE_READY\n" {
			t.Fatal("child did not acquire lease", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child lease timeout")
	}
	return c
}

func (c *maintenanceChild) end(t *testing.T, kill bool) {
	t.Helper()
	if kill {
		if e := c.cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
	} else {
		_ = c.input.Close()
	}
	e := c.cmd.Wait()
	c.finished = true
	if !kill && e != nil {
		t.Fatal(e)
	}
	if kill && e == nil {
		t.Fatal("killed child reported success")
	}
}

func goMaintenanceChild(t *testing.T, root, mode string) *maintenanceChild {
	t.Helper()
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(self, "-test.run=^TestControlMaintenanceSubprocess$")
	cmd.Env = append(os.Environ(), "PANEL_M332_TEST_ROOT="+root, "PANEL_M332_TEST_MODE="+mode)
	return startMaintenanceChild(t, cmd)
}

func installerModule(t *testing.T) string {
	t.Helper()
	cwd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{filepath.Join(cwd, "packaging/installer-guard.py"), filepath.Join(cwd, "../../packaging/installer-guard.py")} {
		if _, e := os.Stat(path); e == nil {
			return path
		}
	}
	t.Fatal("installer source not available in source fixture cwd")
	return ""
}

const maintenancePythonChild = `import importlib.util, pathlib, sys
spec=importlib.util.spec_from_file_location('guard_fixture',sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
g=m.Guard(pathlib.Path(sys.argv[2]))
with g.recovery_lease():
 print('LEASE_READY',flush=True)
 sys.stdin.read()
`

func pythonMaintenanceCommand(t *testing.T, root string) *exec.Cmd {
	t.Helper()
	return exec.Command("/usr/bin/python3", "-c", maintenancePythonChild, installerModule(t), root)
}

func TestControlMaintenanceIndependentProcessesAndInstaller(t *testing.T) {
	s, program := maintenanceFixture(t)
	root := s.Config.SystemRoot
	t.Run("Go_writer_blocks_backup_and_Python_installer", func(t *testing.T) {
		child := goMaintenanceChild(t, root, "maintenance")
		if f, e := s.backupRestoreMaintenanceLease("", ""); e == nil {
			f.Close()
			t.Fatal("backup overlapped live writer")
		}
		cmd := pythonMaintenanceCommand(t, root)
		if b, e := cmd.CombinedOutput(); e == nil || !strings.Contains(string(b), "BlockingIOError") {
			t.Fatal("installer overlapped Go", string(b), e)
		}
		child.end(t, false)
	})
	t.Run("Python_installer_blocks_Go_release_and_maintenance", func(t *testing.T) {
		child := startMaintenanceChild(t, pythonMaintenanceCommand(t, root))
		if f, _, e := installedExecutorLeaseAt(root, program); e == nil {
			f.Close()
			t.Fatal("SSH release lease overlapped installer")
		}
		if f, e := s.controlMaintenanceLease(); e == nil {
			f.Close()
			t.Fatal("backup overlapped installer")
		}
		child.end(t, false)
	})
	t.Run("independent_helper_keeps_its_own_release_lease_and_SIGKILL_releases_it", func(t *testing.T) {
		child := goMaintenanceChild(t, root, "release")
		second, _, e := installedExecutorLeaseAt(root, program)
		if e != nil {
			t.Fatal("parent/helper shared leases conflicted", e)
		}
		second.Close()
		if b, e := pythonMaintenanceCommand(t, root).CombinedOutput(); e == nil || !strings.Contains(string(b), "BlockingIOError") {
			t.Fatal("installer overlapped live helper", string(b), e)
		}
		child.end(t, true)
		next := startMaintenanceChild(t, pythonMaintenanceCommand(t, root))
		next.end(t, false)
	})
	t.Run("retained_restore_marker_survives_SIGKILL", func(t *testing.T) {
		child := goMaintenanceChild(t, root, "retained")
		child.end(t, true)
		if f, e := s.backupRestoreMaintenanceLease("", ""); e == nil {
			f.Close()
			t.Fatal("crashed restore treated as idle")
		}
		if e := s.controlMaintenanceAdmission("", ""); e == nil {
			t.Fatal("SSH admitted after crashed restore")
		}
		id, sha := strings.Repeat("a", 32), strings.Repeat("b", 64)
		f, e := s.backupRestoreMaintenanceLease(id, sha)
		if e != nil {
			t.Fatal("original authenticated worker cannot resume", e)
		}
		f.Close()
		g, e := s.armRecoveryActiveGuard(id, sha)
		if e != nil {
			t.Fatal(e)
		}
		if e = g.clear(); e != nil {
			t.Fatal(e)
		}
		g.close()
		f, e = s.backupRestoreMaintenanceLease("", "")
		if e != nil {
			t.Fatal(e)
		}
		f.Close()
	})
}

func TestControlMaintenanceUnsafeLockIsRetained(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "directory", "fifo", "data", "public-mode", "foreign-owner", "writable-parent"} {
		t.Run(kind, func(t *testing.T) {
			s, _ := maintenanceFixture(t)
			p := filepath.Join(s.Config.StateDir, controlMaintenanceLock)
			switch kind {
			case "symlink":
				if e := os.Symlink("/not-present-private-lock", p); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				putMaintenance(t, p, nil, 0600)
				if e := os.Link(p, p+".original"); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				if e := unix.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			case "data":
				putMaintenance(t, p, []byte("retain original"), 0600)
			case "public-mode":
				putMaintenance(t, p, nil, 0644)
			case "foreign-owner":
				putMaintenance(t, p, nil, 0600)
				if e := os.Chown(p, 65534, 65534); e != nil {
					t.Fatal(e)
				}
			case "writable-parent":
				putMaintenance(t, p, nil, 0600)
				if e := os.Chmod(s.Config.StateDir, 0770); e != nil {
					t.Fatal(e)
				}
			}
			var before, after unix.Stat_t
			if e := unix.Lstat(p, &before); e != nil {
				t.Fatal(e)
			}
			if f, e := s.controlMaintenanceLease(); e == nil {
				f.Close()
				t.Fatal("unsafe lock accepted")
			}
			if e := unix.Lstat(p, &after); e != nil || !sameRecoveryStageSource(before, after) {
				t.Fatal("foreign lock was repaired", e)
			}
		})
	}
}

func TestControlMaintenanceRetainedMarkersAndExactRestoreOwner(t *testing.T) {
	for _, name := range []string{"writing", "website.json", "first.json"} {
		for _, kind := range []string{"torn-file", "broken-link", "directory"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				s, _ := maintenanceFixture(t)
				p := s.systemPath("/var/lib/panel-installer/" + name)
				switch kind {
				case "torn-file":
					putMaintenance(t, p, []byte("torn"), 0600)
				case "broken-link":
					if e := os.Symlink("/missing-marker", p); e != nil {
						t.Fatal(e)
					}
				case "directory":
					if e := os.Mkdir(p, 0700); e != nil {
						t.Fatal(e)
					}
				}
				if f, e := s.backupRestoreMaintenanceLease("", ""); e == nil {
					f.Close()
					t.Fatal("pending installer admitted backup")
				}
				if e := s.controlMaintenanceAdmission("", ""); e == nil {
					t.Fatal("pending installer admitted SSH")
				}
			})
		}
	}
	id, sha := strings.Repeat("a", 32), strings.Repeat("b", 64)
	for _, kind := range []string{"exact", "other-id", "other-snapshot", "unknown-field", "duplicate-field", "torn", "oversize", "symlink", "hardlink", "public-mode", "fifo"} {
		t.Run("restore/"+kind, func(t *testing.T) {
			s, _ := maintenanceFixture(t)
			p := s.systemPath(recoveryActivePath)
			raw, _ := json.Marshal(recoveryActiveReceipt{"panel-recovery-active-v1", id, sha})
			switch kind {
			case "other-id":
				raw, _ = json.Marshal(recoveryActiveReceipt{"panel-recovery-active-v1", strings.Repeat("c", 32), sha})
			case "other-snapshot":
				raw, _ = json.Marshal(recoveryActiveReceipt{"panel-recovery-active-v1", id, strings.Repeat("d", 64)})
			case "unknown-field":
				raw = append(raw[:len(raw)-1], []byte(`,"bypass":true}`)...)
			case "duplicate-field":
				raw = append(raw[:len(raw)-1], []byte(`,"import_id":"`+id+`"}`)...)
			case "torn":
				raw = []byte("{")
			case "oversize":
				raw = []byte(strings.Repeat(" ", 1025))
			}
			switch kind {
			case "symlink":
				if e := os.Symlink("/missing-recovery-marker", p); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				if e := unix.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			default:
				putMaintenance(t, p, raw, 0600)
			}
			if kind == "hardlink" {
				if e := os.Link(p, p+".hold"); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "public-mode" {
				if e := os.Chmod(p, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if e := s.controlMaintenanceAdmission("", ""); e == nil {
				t.Fatal("ordinary operation ignored restore marker")
			}
			e := s.controlMaintenanceAdmission(id, sha)
			if kind == "exact" && e != nil || kind != "exact" && e == nil {
				t.Fatal("restore marker ownership", kind, e)
			}
		})
	}
}

func TestControlMaintenanceSSHPendingBridgesHelperHandoff(t *testing.T) {
	s, m, in, _ := sshMutationFixture(t)
	ctx := context.Background()
	if _, e := s.prepareCoordinatedSSHChange(ctx, in.ID, in.Actor, in.Settings, in.SourceRevision, in.Firewall); e != nil {
		t.Fatal(e)
	}
	// No helper is running here, but the durable prepared intent blocks snapshots.
	if f, e := s.backupRestoreMaintenanceLease("", ""); e == nil {
		f.Close()
		t.Fatal("snapshot entered between prepare and helper")
	}
	if _, e := s.rollbackSSHChange(ctx, in.ID); e != nil {
		t.Fatal(e)
	}
	lease, e := s.backupRestoreMaintenanceLease("", "")
	if e != nil {
		t.Fatal(e)
	}
	before := len(m.events)
	if _, e := s.prepareCoordinatedSSHChange(ctx, core.ID(), in.Actor, in.Settings, in.SourceRevision, in.Firewall); e == nil {
		lease.Close()
		t.Fatal("SSH preparation overlapped full snapshot lease")
	}
	if len(m.events) != before {
		t.Fatal("SSH changed runtime before admission")
	}
	lease.Close()
	if e := s.checkSSHChanges(); e != nil {
		t.Fatal("read-only checker changed or blocked on maintenance", e)
	}
}

func TestControlMaintenanceUninstalledAPIDoesNotPrepareSSHOrBackup(t *testing.T) {
	s, _, in, runs := sshMutationFixture(t)
	mux := http.NewServeMux()
	s.sshConfigurationRoutes(mux)
	for _, path := range []string{"apply", "commit", "rollback"} {
		t.Run(path, func(t *testing.T) {
			body, _ := json.Marshal(in)
			if path != "apply" {
				body, _ = json.Marshal(map[string]string{"id": in.ID, "actor": in.Actor})
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/security/ssh/"+path, strings.NewReader(string(body))))
			if w.Code != 409 || *runs != 0 {
				t.Fatal("uninstalled mutation admitted", w.Code, *runs)
			}
		})
	}
	if _, e := os.Lstat(filepath.Join(s.Config.StateDir, "ssh-config-changes")); !os.IsNotExist(e) {
		t.Fatal("uninstalled API published SSH intent", e)
	}
	if _, e := s.createSystemBackup(context.Background(), core.SystemBackupCreateRequest{ID: core.ID(), Passphrase: "private-fixture-backup-password"}); e == nil {
		t.Fatal("test executable created host backup")
	}
}
