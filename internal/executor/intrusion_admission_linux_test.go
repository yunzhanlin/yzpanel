//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestIntrusionBridgePresenceBlocksSharedMutationHardeningRecoveryAndUpgrade(t *testing.T) {
	for _, kind := range []string{"partial", "directory", "symlink", "hardlink", "fifo", "public"} {
		t.Run(kind, func(t *testing.T) {
			f := newHardeningFixture(t)
			s := f.s
			tx, err := s.lockSecurityRecovery(true)
			if err != nil {
				t.Fatal(err)
			}
			tx.close()
			marker := filepath.Join(s.Config.SecurityDir, intrusionPendingName)
			foreign := filepath.Join(s.Config.SystemRoot, "foreign-original")
			if err = os.WriteFile(foreign, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "partial":
				err = os.WriteFile(marker, []byte("{"), 0600)
			case "directory":
				err = os.Mkdir(marker, 0700)
			case "symlink":
				err = os.Symlink("missing-original", marker)
			case "hardlink":
				err = os.Link(foreign, marker)
			case "fifo":
				err = unix.Mkfifo(marker, 0600)
			case "public":
				err = os.WriteFile(marker, nil, 0600)
				if err == nil {
					err = os.Chmod(marker, 0666)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if err = s.intrusionPendingAdmission(); err == nil {
				t.Fatal("present unknown latch accepted")
			}
			tx, err = s.lockSecurityRecovery(true)
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.admission(); err == nil {
				t.Fatal("shared security admitted pending intrusion")
			}
			if err = tx.recover(context.Background()); err == nil {
				t.Fatal("legacy recovery crossed foreign intrusion authority")
			}
			tx.close()
			if close, err := s.lockHardeningCompatibility(); err == nil {
				close()
				t.Fatal("hardening compatibility bypassed pending intrusion")
			}
			if err = s.checkSecurityAppsRecovery(); err == nil {
				t.Fatal("program replacement admitted pending intrusion")
			}
			if err = s.securityRecoveryPending(); err == nil {
				t.Fatal("old status ignored pending intrusion")
			}
			page := s.securityRecoveryPage()
			if !page.Blocked || page.State == "ready" || page.Current != nil {
				t.Fatal("new authority misreported as ready or fabricated legacy record", page)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) || f.writes != 0 {
				t.Fatal("read/refusal repaired evidence or ran a mutation")
			}
		})
	}
}

func TestIntrusionBridgeKnownAbsenceAndUnsafeParentsNeverRepair(t *testing.T) {
	for _, kind := range []string{"missing-anchor", "missing-parent", "writable-anchor", "readonly-anchor", "linked-anchor", "foreign-anchor", "linked-parent", "unknown-history"} {
		t.Run(kind, func(t *testing.T) {
			f := newHardeningFixture(t)
			s := f.s
			anchor := s.Config.SecurityDir
			switch kind {
			case "missing-anchor":
				if err := os.Remove(anchor); err != nil {
					t.Fatal(err)
				}
			case "missing-parent":
				s.Config.SecurityDir = filepath.Join(s.Config.SystemRoot, "not-created", "security")
			case "writable-anchor":
				if err := os.Chmod(anchor, 0777); err != nil {
					t.Fatal(err)
				}
			case "readonly-anchor":
				if err := os.Chmod(anchor, 0500); err != nil {
					t.Fatal(err)
				}
			case "linked-anchor":
				if err := os.Remove(anchor); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("foreign", anchor); err != nil {
					t.Fatal(err)
				}
			case "foreign-anchor":
				if err := os.Chown(anchor, 1, 1); err != nil {
					t.Fatal(err)
				}
			case "linked-parent":
				link := filepath.Join(s.Config.SystemRoot, "linked-parent")
				if err := os.Symlink("missing-parent", link); err != nil {
					t.Fatal(err)
				}
				s.Config.SecurityDir = filepath.Join(link, "security")
			case "unknown-history":
				history := filepath.Join(anchor, intrusionJournalDirectory)
				if err := os.Mkdir(history, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(history, "unknown.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			err := s.intrusionPendingAdmission()
			wantAbsent := kind == "missing-anchor" || kind == "missing-parent"
			if (err == nil) != wantAbsent || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) || f.writes != 0 {
				t.Fatal("absence guessed, unknown authority trusted, or source repaired", kind, err)
			}
		})
	}
}

func TestIntrusionBridgePendingBlocksSSHPreparationBeforeUserChanges(t *testing.T) {
	s, m, revision := sshProtectionFixture(t, false)
	main := s.systemPath("/etc/ssh/sshd_config")
	original, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	events := len(m.events)
	if err = os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.prepareCoordinatedSSHChange(context.Background(), core.ID(), core.ID(), previewSettings(), revision, m.fw); err == nil {
		t.Fatal("SSH replacement crossed crash-surviving intrusion latch")
	}
	after, err := os.ReadFile(main)
	if err != nil || !bytes.Equal(original, after) || len(m.events) != events {
		t.Fatal("SSH refusal changed config, daemon, firewall or bans", err, m.events)
	}
	if _, err = os.Lstat(filepath.Join(s.Config.StateDir, "ssh-config-changes", "current.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("SSH publish reached past intrusion refusal", err)
	}
}

// Selected only by the owning test process below; never part of production.
func TestOwnedIntrusionBridgeLeaseHolder(t *testing.T) {
	if os.Getenv("PANEL_INTRUSION_BRIDGE_CHILD") != "m479-owned-v1" {
		t.Skip("owned private holder only")
	}
	var c Config
	if json.Unmarshal([]byte(os.Getenv("PANEL_INTRUSION_BRIDGE_CONFIG")), &struct {
		Root     *string `json:"root"`
		State    *string `json:"state"`
		Security *string `json:"security"`
	}{&c.SystemRoot, &c.StateDir, &c.SecurityDir}) != nil {
		t.Fatal("private config invalid")
	}
	for _, name := range []string{c.SystemRoot, c.StateDir, c.SecurityDir} {
		rel, err := filepath.Rel(os.Getenv("TMPDIR"), name)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || !filepath.IsAbs(name) || filepath.Clean(name) != name {
			t.Fatal("owned temp fixture required")
		}
	}
	c.Run = func(context.Context, string, ...string) (string, error) {
		return "", errors.New("native commands forbidden in owned holder")
	}
	s := New(c)
	close, err := s.lockIntrusionCompatibility(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	lock, err := s.intrusionMutationLockContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ready := os.NewFile(3, "owned-ready")
	if ready == nil {
		t.Fatal("missing ready pipe")
	}
	if _, err = io.WriteString(ready, "held\n"); err != nil {
		t.Fatal(err)
	}
	ready.Close()
	time.Sleep(30 * time.Second)
	t.Fatal("owning test did not terminate private holder")
}

func TestIntrusionBridgeProducerKillKeepsLatchAndPermitsOnlyOriginalRecovery(t *testing.T) {
	s, lock, p, raw, d, _ := intrusionAdvanceFixture(t)
	lock.Close()
	config, _ := json.Marshal(map[string]string{"root": s.Config.SystemRoot, "state": s.Config.StateDir, "security": s.Config.SecurityDir})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOwnedIntrusionBridgeLeaseHolder$", "-test.count=1", "-test.timeout=15s")
	cmd.Env = append(os.Environ(), "PANEL_INTRUSION_BRIDGE_CHILD=m479-owned-v1", "PANEL_INTRUSION_BRIDGE_CONFIG="+string(config))
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	cmd.ExtraFiles = []*os.File{writer}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	cmd.WaitDelay = time.Second
	if err = cmd.Start(); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	writer.Close()
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	reader.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil || line != "held\n" {
		t.Fatal("own holder did not bind both leases", err, output.String())
	}
	if tx, err := s.lockSecurityRecovery(true); err == nil {
		tx.close()
		t.Fatal("child did not hold cross-process security lease")
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("private holder not actually killed", err, output.String())
	}
	tx, err := s.lockSecurityRecovery(true)
	if err != nil {
		t.Fatal("dead holder retained kernel lease", err)
	}
	if err = tx.admission(); err == nil {
		tx.close()
		t.Fatal("process death incorrectly cleared durable latch")
	}
	tx.close()
	_, current, err := s.intrusionJournalPending()
	if err != nil || !bytes.Equal(raw, current) {
		t.Fatal("producer kill changed original record", err)
	}
	recoverCtx := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
	if err = s.recoverIntrusionOperation(recoverCtx, map[string]any{"transaction_id": p.ID, "plan_sha256": hardeningJournalDigest(raw)}, func(string) {}); err != nil {
		t.Fatal("original recovery blocked by its own latch", err)
	}
	if err = s.intrusionPendingAdmission(); err != nil || len(d.Scalars) != 0 || len(d.Templates) != 0 || d.Applies != 0 {
		t.Fatal("closed original recovery replayed native operations", err)
	}
}
