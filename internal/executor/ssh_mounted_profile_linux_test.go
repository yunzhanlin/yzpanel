//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Only private fixture paths are remapped. The actual production hardening
// arguments are otherwise retained. Service/nft/jail effects are explicit
// adapters; file exchange, mounts, process death and sshd parsing are real.
func sshMountedFixtureArgs(root, self, id, mode string) ([]string, error) {
	args, err := sshChangeHelperArgs("apply", id)
	if err != nil {
		return nil, err
	}
	for i, v := range args {
		if strings.HasPrefix(v, "--unit=") {
			args[i] = "--unit=panel-ssh-mount-" + id + "-" + mode
		}
		if strings.HasPrefix(v, "--property=ReadWritePaths=") {
			var paths []string
			for _, p := range strings.Fields(strings.TrimPrefix(v, "--property=ReadWritePaths=")) {
				if p == "/var/lib/panel-executor" {
					paths = append(paths, filepath.Join(root, "state"))
				} else {
					paths = append(paths, filepath.Join(root, strings.TrimPrefix(p, "/")))
				}
			}
			args[i] = "--property=ReadWritePaths=" + strings.Join(paths, " ")
		}
	}
	cut := slices.Index(args, "--")
	if cut < 0 {
		return nil, errors.New("helper argument boundary missing")
	}
	args = args[:cut]
	args = append(args, "--property=Environment=PANEL_SSH_MOUNT_ROOT="+root+" PANEL_SSH_MOUNT_MODE="+mode, "--", self, "-test.run=^TestSSHMountedProfileChild$", "-test.v")
	return args, nil
}

func TestSSHMountedProfileChild(t *testing.T) {
	root, mode := os.Getenv("PANEL_SSH_MOUNT_ROOT"), os.Getenv("PANEL_SSH_MOUNT_MODE")
	if root == "" {
		t.Skip("private systemd child helper")
	}
	if os.Geteuid() != 0 || !strings.HasPrefix(root, "/var/lib/panel-ssh-preview-tests/case-") || filepath.Clean(root) != root {
		t.Fatal("private fixture required")
	}
	s := New(Config{SystemRoot: root, StateDir: filepath.Join(root, "state"), SecurityDir: filepath.Join(root, "etc/panel/security-apps")})
	current, e := s.sshChangeStatus()
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.sshChangeReceiptByID(current.ID)
	if e != nil {
		t.Fatal(e)
	}
	m := &sshProtectionModel{sshChangeModel: &sshChangeModel{s: s, timerActive: true}, fw: r.Protection.Firewall, firewallActive: r.Protection.FirewallActive, jailActive: r.Protection.JailActive, bans: slices.Clone(r.Protection.Bans)}
	s.Config.Run = m.run
	s.Config.Inspect = m.run
	out, e := m.output(context.Background(), false)
	if e != nil {
		t.Fatal(e)
	}
	m.listenerPorts = parseSSHD(out).Ports
	for _, ports := range [][]int{r.Original.Ports, sshPendingPorts(r), r.Desired.Ports} {
		nft, e := renderFirewall(m.fw, "panel", ports...)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile(s.systemPath(firewallConfigPath))
		if e != nil {
			t.Fatal(e)
		}
		if string(raw) == nft {
			m.firewallPorts = slices.Clone(ports)
		}
		jail, e := sshJailData(r.Protection, ports)
		if e != nil {
			t.Fatal(e)
		}
		name := sshBaseJail
		if r.Protection.JailKind == "app" {
			name = "/etc/fail2ban/jail.d/" + intrusionJailFile
		}
		raw, e = os.ReadFile(s.systemPath(name))
		if e != nil {
			t.Fatal(e)
		}
		if string(raw) == string(jail) {
			m.jailPorts = slices.Clone(ports)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	switch mode {
	case "apply", "kill-after-exchange":
		m.killAfterWrite = mode == "kill-after-exchange"
		r, e = s.applyPreparedSSHChange(ctx, r.ID)
	case "commit":
		r, e = s.commitSSHChange(ctx, r.ID, r.Actor)
	case "rollback":
		r, e = s.rollbackSSHChange(ctx, r.ID)
	case "recover":
		e = s.recoverSSHChanges(ctx)
	case "kill-before-publish":
		var tx *sshChangeTransaction
		tx, e = s.lockSSHChange(false)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.close()
		tx.receipt = r
		tx.receipt.BootID, tx.receipt.ArmedBootNS, e = sshBootStamp()
		if e != nil {
			t.Fatal(e)
		}
		if e = tx.save("applying"); e != nil {
			t.Fatal(e)
		}
		var dir *os.Root
		dir, _, e = s.createSSHLocalStage(filepath.Dir(r.Files[0].Before.Name), r.ID)
		if e != nil {
			t.Fatal(e)
		}
		defer dir.Close()
		if _, e = s.stageSSHFile(dir, 0, false, r.Files[0].Before, r.Files[0].Pending.Data); e != nil {
			t.Fatal(e)
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	default:
		t.Fatal("private test operation")
	}
	if e != nil {
		t.Fatal(e)
	}
	_ = json.NewEncoder(os.Stdout).Encode(publicSSHChange(r))
}

func TestSSHMountedProfileTransactionsAndCrashRecovery(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_MOUNT_PROFILE") != "1" {
		t.Skip("explicit private systemd mount profile acceptance")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated root runner required")
	}
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"apply-commit", "apply-rollback", "death-before-publication", "death-after-exchange"} {
		t.Run(kind, func(t *testing.T) {
			s, _, revision := sshProtectionFixture(t, true)
			id, actor := core.ID(), core.ID()
			r, e := s.prepareCoordinatedSSHChange(context.Background(), id, actor, previewSettings(), revision, core.FirewallConfig{Revision: 1, Enabled: true, DefaultAction: "drop"})
			if e != nil {
				t.Fatal(e)
			}
			invoke := func(mode string, killed bool) {
				t.Helper()
				args, e := sshMountedFixtureArgs(s.Config.SystemRoot, self, id, mode)
				if e != nil {
					t.Fatal(e)
				}
				out, e := RunCommandWithTimeout(context.Background(), 100*time.Second, "/usr/bin/systemd-run", args...)
				if killed {
					if e == nil {
						t.Fatal("process did not reach death boundary", out)
					}
				} else if e != nil {
					t.Fatal(mode, e, out)
				}
			}
			switch kind {
			case "apply-commit":
				invoke("apply", false)
				pending := testSSHProof(t, s, id)
				if pending.Format != 2 {
					t.Fatal("local identities not published")
				}
				invoke("commit", false)
				after := readSSHChangeTest(t, s)
				if after.Phase != "committed" {
					t.Fatal(after.Phase)
				}
			case "apply-rollback":
				invoke("apply", false)
				invoke("rollback", false)
				assertSSHOriginalFiles(t, s, r)
			case "death-before-publication":
				invoke("kill-before-publish", true)
				after := readSSHChangeTest(t, s)
				if after.Format != 1 || after.Phase != "applying" {
					t.Fatal(after.Format, after.Phase)
				}
				invoke("recover", false)
				assertSSHOriginalFiles(t, s, r)
			case "death-after-exchange":
				invoke("kill-after-exchange", true)
				after := readSSHChangeTest(t, s)
				if after.Format != 2 || after.Phase != "applying" {
					t.Fatal(after.Format, after.Phase)
				}
				invoke("recover", false)
				assertSSHOriginalFiles(t, s, r)
			}
			if kind != "apply-commit" && readSSHChangeTest(t, s).Phase != "rolled_back" {
				t.Fatal("recovery did not close original ID")
			}
		})
	}
}
