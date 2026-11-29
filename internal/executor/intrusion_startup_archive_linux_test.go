//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestIntrusionStartupArchiveCapturesOnlyOriginalControl(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private production journal permissions require root")
	}
	for _, scenario := range []string{"complete", "other-attempt", "other-control", "symlink", "fifo", "hard-link", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			g := intrusionBackendGuard{ID: core.ID(), Attempt: core.ID(), Protection: &intrusionStartupProtectionContract{Control: core.ID()}}
			base := privateFixtureDir(t)
			op := intrusionBackendOperationName(g)
			source := filepath.Join(intrusionStartupGateDirectory, op, g.Protection.Control, "snapshot.json")
			for _, tree := range intrusionStartupArchiveRoots {
				dir := filepath.Join(base, tree, op)
				if tree != intrusionStartupFileDirectory {
					dir = filepath.Join(dir, g.Protection.Control)
				}
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			contents := []byte{0, 0xff, '\n'}
			if err := os.WriteFile(filepath.Join(base, source), contents, 0600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(filepath.Join(base, source))
			var err error
			switch scenario {
			case "other-attempt":
				err = os.Mkdir(filepath.Join(base, intrusionStartupFileDirectory, core.ID()+"-"+core.ID()), 0700)
			case "other-control":
				err = os.Mkdir(filepath.Join(filepath.Dir(dir), core.ID()), 0700)
			case "symlink":
				err = os.Symlink("snapshot.json", filepath.Join(dir, "alias.json"))
			case "fifo":
				err = unix.Mkfifo(filepath.Join(dir, "pipe"), 0600)
			case "hard-link":
				err = os.Link(filepath.Join(base, source), filepath.Join(dir, "alias.json"))
			case "empty":
				err = os.WriteFile(filepath.Join(dir, "partial.json"), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			witnesses := map[string][]byte{"arm.json": []byte("arm"), "fence.json": []byte("fence"), "observation.json": []byte("observation")}
			raw, err := intrusionStartupArchiveImage(context.Background(), root, g, []byte("guard"), witnesses)
			if scenario != "complete" {
				if err == nil {
					t.Fatalf("accepted unsafe input %s", scenario)
				}
				return
			}
			var archive intrusionStartupArchive
			if err != nil || json.Unmarshal(raw, &archive) != nil || len(archive.Files) != 1 ||
				!bytes.Equal(archive.Files[source], contents) || archive.Control != g.Protection.Control ||
				archive.GuardSHA256 != core.Hash("guard") || archive.ObserverSHA256["observation.json"] != core.Hash("observation") {
				t.Fatal("archive lost original binary evidence or binding", err)
			}
		})
	}
}

func TestIntrusionStartupArchiveDoesNotReplacePublishedEvidence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private production journal permissions require root")
	}
	ctx := context.Background()
	root, err := os.OpenRoot(privateFixtureDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := core.ID() + "-" + core.ID() + ".json"
	raw := []byte("first complete archive\n")
	interrupted := errors.New("caller stopped before publication")
	err = publishIntrusionStartupArchive(ctx, root, name, raw, func(context.Context) error { return interrupted })
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	if _, err = root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interrupted publication made a named record", err)
	}
	current := func(context.Context) error { return nil }
	if err = publishIntrusionStartupArchive(ctx, root, name, raw, current); err != nil {
		t.Fatal(err)
	}
	_, before, err := intrusionRejoinRead(root, name, name, intrusionStartupArchiveBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err = publishIntrusionStartupArchive(ctx, root, name, raw, current); err != nil {
		t.Fatal(err)
	}
	if err = publishIntrusionStartupArchive(ctx, root, name, []byte("different"), current); err == nil {
		t.Fatal("existing archive overwritten or accepted with different bytes")
	}
	saved, after, err := intrusionRejoinRead(root, name, name, intrusionStartupArchiveBytes)
	if err != nil || before != after || !bytes.Equal(saved, raw) {
		t.Fatal("published inode, metadata or bytes changed", err)
	}
}

func TestOwnedM550ArchiveOriginalReplacement(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M550_ARCHIVE") != "debian12-original-m547-observed-permanent-startup" {
		t.Skip("explicit original M547 private archive only")
	}
	const base = "/var/lib/panel-m511-qa/m550-archive-v1"
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, me := os.ReadFile("/etc/machine-id")
	exe, ee := os.Executable()
	if he != nil || be != nil || me != nil || ee != nil || host != "lima-panel-managed-m511-debian12" ||
		string(boot) != intrusionM534RecoveredBoot || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" ||
		exe != base+"/executor.test" || os.Geteuid() != 0 {
		t.Fatal("fixed QA machine, boot and executable required")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM547QA + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	dispatched := false
	noCommand := func(context.Context, string, ...string) (string, error) {
		dispatched = true
		return "", errors.New("archive must perform no external action")
	}
	s.Config.Run, s.Config.Inspect = noCommand, noCommand
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	g, guard, err := s.intrusionBackendGuardPending()
	const guardSHA = "7ea9222d508971d9bdec3f45dc404580657b774242ea8ae03c0d5ac90970631a"
	if err != nil || hardeningJournalDigest(guard) != guardSHA ||
		g.ID != "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b" || g.Attempt != "552706d19b21e77f483f3f505d229e46" {
		t.Fatal("fixed original guard required", err)
	}
	archive, err := os.OpenRoot(filepath.Join(s.Config.SecurityDir, intrusionStartupArchiveDirectory))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	name := intrusionBackendOperationName(g) + ".json"
	if _, err = archive.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("original QA archive is not a new publication")
	}
	do := func() {
		handled, e := s.withIntrusionStartupReplacementArchive(ctx, lock, g, guard, func(intrusionStartupArchivedReplacement) error {
			return nil
		})
		if handled == nil || e != nil || dispatched {
			t.Fatalf("wrong archive-only recovery result: found=%v commands=%v err=%v", handled != nil, dispatched, e)
		}
	}
	do()
	raw, first, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	var data intrusionStartupArchive
	if err != nil || !first.Exists || json.Unmarshal(raw, &data) != nil || len(data.Entries) != 45 || len(data.Files) != 33 ||
		data.GuardSHA256 != guardSHA || data.ID != g.ID || data.Attempt != g.Attempt || data.Control != g.Protection.Control {
		t.Fatal("actual original archived evidence incomplete", err)
	}
	do()
	saved, second, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || first != second || !bytes.Equal(raw, saved) {
		t.Fatal("same original recovery changed archive evidence", err)
	}
	_, current, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(current, guard) {
		t.Fatal("original pending guard changed", err)
	}
	t.Logf("archive SHA-256 %s, %d entries, %d original files, inode %d", first.SHA256, len(data.Entries), len(data.Files), first.Inode)
}
