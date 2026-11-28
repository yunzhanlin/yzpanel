//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestSSHChangeReadOnlyStatusAndAdmission(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	status, err := s.sshChangeStatus()
	if err != nil || status.Phase != "none" {
		t.Fatal(status, err)
	}
	if err := s.checkSSHChanges(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(s.Config.StateDir, "ssh-config-changes")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only observer created recovery state", err)
	}
	id, actor := core.ID(), core.ID()
	if _, err := s.prepareSSHChange(id, actor, previewSettings(), original, revision); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSSHChanges(); err == nil {
		t.Fatal("pending transaction admitted update")
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	before := readSSHChangeTest(t, s)
	status, err = s.sshChangeStatus()
	if err != nil || status.ID != id || !status.Pending || status.Owner != actor || status.ProofReady || status.ConfirmationCommand == "" {
		t.Fatal(status, err)
	}
	if after := readSSHChangeTest(t, s); !reflect.DeepEqual(before, after) {
		t.Fatal("status read mutated receipt")
	}
	if _, err := s.rollbackSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSSHChanges(); err != nil {
		t.Fatal("terminal recovery blocks admission", err)
	}
	if m.timerActive {
		t.Fatal("observer started a timer")
	}
}

func TestSSHChangeRecoveryPreservesLiveWriterAndUnexpiredLogin(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id := core.ID()
	if _, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	before := m.reloads
	if err := s.recoverSSHChanges(context.Background()); err != nil || m.reloads != before {
		t.Fatal("unexpired pending login rolled back", err)
	}
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.recoverSSHChanges(context.Background()); err != nil {
		t.Fatal("live owner was treated as orphan", err)
	}
	if err := s.checkSSHChanges(); err == nil {
		t.Fatal("live owner admitted installer")
	}
	tx.close()
}

func TestSSHChangeRecoveryDueUsesBootAndMonotonicTime(t *testing.T) {
	boot, now, err := sshBootStamp()
	if err != nil {
		t.Fatal(err)
	}
	r := sshChangeReceipt{Phase: "pending_login", BootID: boot, ArmedBootNS: now, Deadline: time.Now().Add(300 * time.Second).Unix()}
	if sshRecoveryDue(r, boot, now, time.Now()) {
		t.Fatal("fresh login budget already expired")
	}
	if !sshRecoveryDue(r, "00000000-0000-0000-0000-000000000000", now, time.Now()) {
		t.Fatal("reboot retained unconfirmed policy")
	}
	if !sshRecoveryDue(r, boot, now+int64(301*time.Second), time.Now().Add(-time.Hour)) {
		t.Fatal("wall-clock reversal extended confirmation forever")
	}
	for _, phase := range []string{"applying", "committing", "rolling_back", "needs_attention"} {
		r.Phase = phase
		if !sshRecoveryDue(r, boot, now, time.Now()) {
			t.Fatal("orphan phase not recovered", phase)
		}
	}
	r.Phase = "committed"
	if sshRecoveryDue(r, "foreign", now+int64(time.Hour), time.Now().Add(time.Hour)) {
		t.Fatal("committed decision reversed")
	}
}

func TestSSHChangeRecoveryBeforeSSHStartupDoesNotStartOrReloadService(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	current, err := tx.read("current.json")
	if err != nil {
		t.Fatal(err)
	}
	current.BootID = "00000000-0000-0000-0000-000000000000"
	tx.receipt = current
	if err := tx.save("pending_login"); err != nil {
		t.Fatal(err)
	}
	tx.close()
	if err := os.Mkdir(s.systemPath("/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	command := m.run
	serviceReads := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && reflect.DeepEqual(args, []string{"show", "ssh.service", "--property=ActiveState", "--value"}) {
			serviceReads++
			return "inactive", nil
		}
		return command(ctx, name, args...)
	}
	reloads := m.reloads
	if err := s.recoverSSHChanges(context.Background()); err != nil {
		t.Fatal(err)
	}
	if serviceReads != 1 || m.reloads != reloads || readSSHChangeTest(t, s).Phase != "rolled_back" {
		t.Fatal("boot recovery started or reloaded inactive SSH", serviceReads, m.reloads)
	}
	assertSSHOriginalFiles(t, s, r)
	info, err := os.Lstat(s.systemPath("/run/sshd"))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
		t.Fatal("fixed runtime prerequisite not prepared", err)
	}
}

func TestSSHChangeExpiredRecoveryReloadsOriginalActiveService(t *testing.T) {
	s, m, original, revision := sshChangeFixture(t)
	id := core.ID()
	r, err := s.prepareSSHChange(id, core.ID(), previewSettings(), original, revision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyPreparedSSHChange(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	tx, err := s.lockSSHChange(false)
	if err != nil {
		t.Fatal(err)
	}
	current, err := tx.read("current.json")
	if err != nil {
		t.Fatal(err)
	}
	current.Deadline = time.Now().Unix() - 1
	tx.receipt = current
	if err := tx.save("pending_login"); err != nil {
		t.Fatal(err)
	}
	tx.close()
	if err := s.recoverSSHChanges(context.Background()); err != nil {
		t.Fatal(err)
	}
	if readSSHChangeTest(t, s).Phase != "rolled_back" || m.timerActive || m.reloads != 2 {
		t.Fatal("expired pending change not recovered", m)
	}
	assertSSHOriginalFiles(t, s, r)
}
