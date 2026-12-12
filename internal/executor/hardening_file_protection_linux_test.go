//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

func TestHardeningFileProtectionNativeLifecycle(t *testing.T) {
	if os.Getenv("PANEL_QA_HARDENING_FILE_PROTECTION") != "1" {
		t.Skip("requires an isolated root Linux file fixture")
	}
	if os.Geteuid() != 0 || !integrityKernelHasCapability() {
		t.Fatal("native fixture requires the kernel write protection capability")
	}
	fixture := t.TempDir()
	private := filepath.Join(fixture, "private")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := os.OpenRoot(private)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	root, err := openTaskStartupDirectory(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const name = "sysctl.conf"
	path := filepath.Join(fixture, name)
	const content = "# private hardening fixture\n"
	if err = os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	pinned, err := openIntegrityFlagTarget(root, name, false)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	defer func() {
		flags, err := readIntegrityInodeFlags(pinned, false)
		if err == nil && flags.Flags&integrityImmutableFlag != 0 {
			if _, err = setIntegrityInodeImmutable(pinned, false, flags, false); err != nil {
				t.Errorf("cannot restore the owned fixture flag: %v", err)
			}
		}
	}()
	state := func() (string, map[string]string) {
		stat, err := readHardeningFileNamedStat(root, name)
		if err != nil {
			t.Fatal(err)
		}
		row := make(map[string]string)
		hardeningFileProtectionStatus(journal, root, core.HardeningProtectionTarget{ID: name, Relative: name, Max: 0644}, stat, true, row)
		return hardeningFileProtectionToken(stat), row
	}
	expected, row := state()
	if row["protection_action"] != "protect" || row["protection_token"] != expected {
		t.Fatalf("unlocked file did not offer protection: %v", row)
	}
	if _, err := changeHardeningFileProtection(root, journal, name, "release", expected); err == nil {
		t.Fatal("release unexpectedly accepted without a corresponding original record")
	}
	before, err := readIntegrityInodeFlags(pinned, false)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := setIntegrityInodeImmutable(pinned, false, before, true)
	if err != nil {
		t.Fatal(err)
	}
	foreignToken, row := state()
	if row["protection_action"] != "" {
		t.Fatalf("external lock offered an action: %v", row)
	}
	if _, err = changeHardeningFileProtection(root, journal, name, "release", foreignToken); err == nil {
		t.Fatal("unexpected release of another system's lock")
	}
	if _, err = setIntegrityInodeImmutable(pinned, false, foreign, false); err != nil {
		t.Fatal(err)
	}
	current, _ := state()
	if _, err = changeHardeningFileProtection(root, journal, name, "protect", foreignToken); err == nil {
		t.Fatal("stale snapshot should be rejected")
	}
	on, err := changeHardeningFileProtection(root, journal, name, "protect", current)
	if err != nil || on.File != name || !on.Protected {
		t.Fatalf("enable: %+v %v", on, err)
	}
	guard := &Service{Config: Config{SystemRoot: fixture, SecurityDir: private}}
	if guard.requireHardeningFileProtectionReleased() == nil {
		t.Fatal("uninstall guard ignored the owned lock")
	}
	_, row = state()
	if row["immutable"] != "云栈写保护" || row["protection_action"] != "release" {
		t.Fatalf("owned lock did not offer release: %v", row)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("ordinary write must be rejected by the kernel: %v", err)
	}
	if err := os.Remove(path); !errors.Is(err, unix.EPERM) {
		t.Fatalf("ordinary unlink must be rejected by the kernel: %v", err)
	}
	off, err := changeHardeningFileProtection(root, journal, name, "release", row["protection_token"])
	if err != nil || off.File != name || off.Protected {
		t.Fatalf("release: %+v %v", off, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != content {
		t.Fatalf("original fixture bytes changed: %v", err)
	}
	if info, err := readIntegrityInodeFlags(pinned, false); err != nil || info != before {
		t.Fatalf("fixture ownership or unrelated inode flag changed: %+v %v", info, err)
	}
	if err = guard.requireHardeningFileProtectionReleased(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name, filepath.Join(fixture, "passwd")); err != nil {
		t.Fatal(err)
	}
	stat, err := readHardeningFileNamedStat(root, "passwd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changeHardeningFileProtection(root, journal, "passwd", "protect", hardeningFileProtectionToken(stat)); err == nil {
		t.Fatal("symbolic link was accepted")
	}
}

func TestHardeningCronProtectionNativeLifecycle(t *testing.T) {
	if os.Getenv("PANEL_QA_HARDENING_FILE_PROTECTION") != "1" {
		t.Skip("requires an isolated root Linux Cron fixture")
	}
	if os.Geteuid() != 0 || !integrityKernelHasCapability() {
		t.Fatal("native fixture requires the kernel write protection capability")
	}
	fixture := t.TempDir()
	cronPath := filepath.Join(fixture, "cron.d")
	private := filepath.Join(fixture, "private")
	for path, mode := range map[string]os.FileMode{cronPath: 0755, private: 0700} {
		if err := os.Mkdir(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	taskPath := filepath.Join(cronPath, "owned-job")
	const content = "# isolated task\n"
	if err := os.WriteFile(taskPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("owned-job", filepath.Join(cronPath, "linked-task")); err != nil {
		t.Fatal(err)
	}
	root, err := openTaskStartupDirectory(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	journal, err := os.OpenRoot(private)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	files, partial := hardeningCronProtectionTargets(root, 16)
	if partial || len(files) != 2 || files[1].Relative != "cron.d/owned-job" {
		t.Fatalf("original Cron inventory: %v partial=%t", files, partial)
	}
	observe := func(target core.HardeningProtectionTarget) map[string]string {
		t.Helper()
		stat, err := readHardeningFileNamedStat(root, target.Relative)
		if err != nil {
			t.Fatal(err)
		}
		row := map[string]string{}
		hardeningFileProtectionStatus(journal, root, target, stat, true, row)
		return row
	}
	linked := files[0]
	if observe(linked)["protection_action"] != "" {
		t.Fatal("a symlink is offered as a protection target")
	}
	linkedStat, err := readHardeningFileNamedStat(root, linked.Relative)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changeHardeningFileProtection(root, journal, linked.ID, "protect", hardeningFileProtectionToken(linkedStat)); err == nil {
		t.Fatal("a symlink accepted direct protection")
	}
	directory, _ := core.FindHardeningProtectionTarget(core.HardeningCronDirectory)
	task := files[1]
	before := map[string]integrityInodeFlagState{}
	for _, target := range []core.HardeningProtectionTarget{task, directory} {
		pin, err := openIntegrityFlagTarget(root, target.Relative, target.Directory)
		if err != nil {
			t.Fatal(err)
		}
		defer pin.Close()
		defer func() {
			current, err := readIntegrityInodeFlags(pin, target.Directory)
			if err == nil && current.Flags&integrityImmutableFlag != 0 {
				if _, err := setIntegrityInodeImmutable(pin, target.Directory, current, false); err != nil {
					t.Errorf("cannot unlock owned Cron fixture: %v", err)
				}
			}
		}()
		before[target.ID], err = readIntegrityInodeFlags(pin, target.Directory)
		if err != nil {
			t.Fatal(err)
		}
		row := observe(target)
		if row["protection_id"] != target.ID || row["protection_action"] != "protect" {
			t.Fatal("missing original Cron protection token", row)
		}
		out, err := changeHardeningFileProtection(root, journal, target.ID, "protect", row["protection_token"])
		if err != nil || !out.Protected {
			t.Fatal("failed to protect exact Cron inode", target.ID, err)
		}
	}
	guard := &Service{Config: Config{SystemRoot: fixture, SecurityDir: private}}
	if guard.requireHardeningFileProtectionReleased() == nil {
		t.Fatal("uninstall guard ignored scoped Cron locks")
	}
	if err := os.WriteFile(filepath.Join(cronPath, "new-task"), []byte(content), 0644); !errors.Is(err, unix.EPERM) {
		t.Fatal("Cron directory allowed a new task entry", err)
	}
	if err := os.Rename(taskPath, filepath.Join(cronPath, "renamed-task")); !errors.Is(err, unix.EPERM) {
		t.Fatal("Cron directory allowed the original task to be renamed", err)
	}
	if err := os.WriteFile(taskPath, []byte("# altered\n"), 0644); !errors.Is(err, unix.EPERM) {
		t.Fatal("existing Cron task allowed content changes", err)
	}
	for _, target := range []core.HardeningProtectionTarget{directory, task} {
		row := observe(target)
		if row["immutable"] != "云栈写保护" || row["protection_action"] != "release" {
			t.Fatal("wrong original Cron state", row)
		}
		out, err := changeHardeningFileProtection(root, journal, target.ID, "release", row["protection_token"])
		if err != nil || out.Protected {
			t.Fatal("failed to release exact Cron inode", target.ID, err)
		}
		pin, err := openIntegrityFlagTarget(root, target.Relative, target.Directory)
		if err != nil {
			t.Fatal(err)
		}
		final, err := readIntegrityInodeFlags(pin, target.Directory)
		pin.Close()
		if err != nil || final != before[target.ID] {
			t.Fatal("Cron identity or original flags changed", target.ID, err)
		}
	}
	if data, err := os.ReadFile(taskPath); err != nil || string(data) != content {
		t.Fatal("existing Cron fixture bytes changed", err)
	}
	if err := guard.requireHardeningFileProtectionReleased(); err != nil {
		t.Fatal(err)
	}
}

func TestHardeningSSHProtectionNativeRejectsIntermediateSymlink(t *testing.T) {
	if os.Getenv("PANEL_QA_HARDENING_FILE_PROTECTION") != "1" {
		t.Skip("requires an isolated root Linux SSH policy fixture")
	}
	if os.Geteuid() != 0 || !integrityKernelHasCapability() {
		t.Fatal("native fixture requires the kernel write protection capability")
	}
	fixture := t.TempDir()
	private := filepath.Join(fixture, "private")
	different := filepath.Join(fixture, "different")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(different, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("different", filepath.Join(fixture, "ssh")); err != nil {
		t.Fatal(err)
	}
	native := filepath.Join(different, "sshd_config")
	if err := os.WriteFile(native, []byte("# isolated SSH configuration\n"), 0644); err != nil {
		t.Fatal(err)
	}
	parent, err := openTaskStartupDirectory(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	journal, err := os.OpenRoot(private)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	target, ok := core.FindHardeningProtectionTarget("ssh-config")
	if !ok {
		t.Fatal("expected fixed SSH target")
	}
	observed, err := readHardeningFileNamedStat(parent, "different/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readHardeningFileNamedStat(parent, target.Relative); !errors.Is(err, unix.ELOOP) {
		t.Fatal("the file inventory followed an intermediate symlink", err)
	}
	if _, err := changeHardeningFileProtection(parent, journal, target.ID, "protect", hardeningFileProtectionToken(observed)); err == nil {
		t.Fatal("an intermediate symlink was used to acquire protection authority")
	}
	current, err := readHardeningFileNamedStat(parent, "different/sshd_config")
	if err != nil || current.Ino != observed.Ino || current.Attributes != observed.Attributes {
		t.Fatal("refusal changed the original file", err)
	}
}
