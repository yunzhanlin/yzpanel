//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func coordinatorSourceFixture(id string) recoveryCoordinatorSource {
	return recoveryCoordinatorSource{ImportID: id, CipherSHA256: strings.Repeat("a", 64), SnapshotSHA256: strings.Repeat("b", 64), CipherIdentity: recoveryImportIdentity{Device: 1, Inode: 2, Size: 12}, StagedDirectory: recoveryWAFDirectory{Device: 1, Inode: 3}, Files: map[string]recoveryImportIdentity{"manifest.json": {Device: 1, Inode: 4, Size: 10}, "control.pbackup": {Device: 1, Inode: 5, Size: 10}}}
}

func coordinatorFixture(t *testing.T) (*Service, recoveryCoordinatorSource) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root coordinator journal fixture")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib/panel-executor"), 0750); err != nil {
		t.Fatal(err)
	}
	return New(Config{SystemRoot: root}), coordinatorSourceFixture(strings.Repeat("1", 32))
}

func TestRecoveryCoordinatorOriginalPhaseResumeAndReadOnlyReplay(t *testing.T) {
	s, source := coordinatorFixture(t)
	w, err := s.openRecoveryCoordinator(source.ImportID)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	webApplied, webVerified, coreApplied := 0, 0, 0
	cut := true
	actions := []recoveryCoordinatorAction{{Name: "web", Apply: func(context.Context) error { webApplied++; return nil }, Verify: func(context.Context) error { webVerified++; return nil }}, {Name: "core", Apply: func(context.Context) error {
		coreApplied++
		if cut {
			return errors.New("owned phase interruption")
		}
		return nil
	}, Verify: func(context.Context) error { return nil }}}
	j, err := w.run(context.Background(), source, actions)
	if err == nil || j.State != "needs_attention" || j.Phases[0].State != "complete" || j.Phases[1].State != "running" {
		t.Fatal(j, err)
	}
	cut = false
	j, err = w.run(context.Background(), source, actions)
	if err != nil || j.State != "complete" || webApplied != 1 || coreApplied != 2 || webVerified != 2 {
		t.Fatal(j, err, webApplied, coreApplied, webVerified)
	}
	p := filepath.Join(w.path, "journal.json")
	before, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if _, err = w.run(context.Background(), source, actions); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p)
	stAfter, _ := os.Stat(p)
	if string(before) != string(after) || !os.SameFile(st, stAfter) || st.ModTime() != stAfter.ModTime() || webApplied != 1 || coreApplied != 2 {
		t.Fatal("completed replay changed original receipt or reapplied phases")
	}
	if strings.Contains(string(after), "password") || strings.Contains(string(after), "passphrase") {
		t.Fatal("journal contains secret fields")
	}
}

func TestRecoveryCoordinatorRejectsSourceOrderAndCompletedMutation(t *testing.T) {
	s, source := coordinatorFixture(t)
	w, err := s.openRecoveryCoordinator(source.ImportID)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	n := 0
	changed := false
	action := recoveryCoordinatorAction{Name: "web", Apply: func(context.Context) error { n++; return nil }, Verify: func(context.Context) error {
		if changed {
			return errors.New("owned altered completed output")
		}
		return nil
	}}
	if _, err = w.run(context.Background(), source, []recoveryCoordinatorAction{action}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	other := source
	other.SnapshotSHA256 = strings.Repeat("c", 64)
	if _, err = w.run(context.Background(), other, []recoveryCoordinatorAction{action}); err == nil {
		t.Fatal("different original source accepted")
	}
	other = source
	other.Files = map[string]recoveryImportIdentity{}
	for k, v := range source.Files {
		other.Files[k] = v
	}
	v := other.Files["control.pbackup"]
	v.Inode++
	other.Files["control.pbackup"] = v
	if _, err = w.run(context.Background(), other, []recoveryCoordinatorAction{action}); err == nil {
		t.Fatal("replaced staged inode accepted")
	}
	reordered := action
	reordered.Name = "core"
	if _, err = w.run(context.Background(), source, []recoveryCoordinatorAction{reordered}); err == nil {
		t.Fatal("different phase plan accepted")
	}
	changed = true
	if _, err = w.run(context.Background(), source, []recoveryCoordinatorAction{action}); err == nil {
		t.Fatal("changed completed output accepted")
	}
	after, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if string(before) != string(after) || n != 1 {
		t.Fatal("refusal rewrote receipt or reapplied a completed phase")
	}
}

func TestRecoveryCoordinatorGlobalLockAndForeignMaterial(t *testing.T) {
	s, source := coordinatorFixture(t)
	w, err := s.openRecoveryCoordinator(source.ImportID)
	if err != nil {
		t.Fatal(err)
	}
	if next, e := s.openRecoveryCoordinator(strings.Repeat("2", 32)); e == nil {
		next.close()
		t.Fatal("another operation bypassed execution lock")
	}
	p := filepath.Join(w.path, "foreign.txt")
	if err = os.WriteFile(p, []byte("preserve-original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = w.read(); err == nil {
		t.Fatal("foreign material adopted")
	}
	data, _ := os.ReadFile(p)
	if string(data) != "preserve-original" {
		t.Fatal("foreign material changed")
	}
	w.close()
	next, err := s.openRecoveryCoordinator(strings.Repeat("2", 32))
	if err != nil {
		t.Fatal(err)
	}
	next.close()
}

func TestRecoveryCoordinatorRejectsDirectoryReplacementAndLinkedJournal(t *testing.T) {
	for _, kind := range []string{"directory", "linked-journal"} {
		t.Run(kind, func(t *testing.T) {
			s, source := coordinatorFixture(t)
			w, err := s.openRecoveryCoordinator(source.ImportID)
			if err != nil {
				t.Fatal(err)
			}
			defer w.close()
			a := []recoveryCoordinatorAction{{Name: "web", Apply: func(context.Context) error { return nil }, Verify: func(context.Context) error { return nil }}}
			if _, err = w.run(context.Background(), source, a); err != nil {
				t.Fatal(err)
			}
			if kind == "directory" {
				if err = os.Rename(w.path, w.path+"-original"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(w.path, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				if err = os.Link(filepath.Join(w.path, "journal.json"), filepath.Join(t.TempDir(), "linked")); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = w.run(context.Background(), source, a); err == nil {
				t.Fatal("foreign identity accepted")
			}
		})
	}
}

func TestRecoveryCoordinatorSIGKILLKeepsCompletedPhase(t *testing.T) {
	if os.Getenv("PANEL_COORDINATOR_KILL_CHILD") == "1" {
		s := New(Config{SystemRoot: os.Getenv("PANEL_COORDINATOR_KILL_ROOT")})
		source := coordinatorSourceFixture(strings.Repeat("1", 32))
		w, err := s.openRecoveryCoordinator(source.ImportID)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		_, err = w.run(context.Background(), source, []recoveryCoordinatorAction{{Name: "web", Apply: func(context.Context) error { return nil }, Verify: func(context.Context) error { return nil }}, {Name: "core", Apply: func(context.Context) error {
			os.WriteFile(os.Getenv("PANEL_COORDINATOR_KILL_READY"), []byte("ready"), 0600)
			select {}
		}, Verify: func(context.Context) error { return nil }}})
		t.Fatal("child unexpectedly returned", err)
	}
	s, source := coordinatorFixture(t)
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryCoordinatorSIGKILLKeepsCompletedPhase$")
	cmd.Env = append(os.Environ(), "PANEL_COORDINATOR_KILL_CHILD=1", "PANEL_COORDINATOR_KILL_ROOT="+s.Config.SystemRoot, "PANEL_COORDINATOR_KILL_READY="+ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if w, err := s.openRecoveryCoordinator(source.ImportID); err == nil {
		w.close()
		t.Fatal("live child did not own global lock")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	w, err := s.openRecoveryCoordinator(source.ImportID)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	j, err := w.read()
	if err != nil || j.Phases[0].State != "complete" || j.Phases[1].State != "running" {
		t.Fatal(j, err)
	}
	apply := []string{}
	verify := []string{}
	a := []recoveryCoordinatorAction{}
	for _, name := range []string{"web", "core"} {
		name := name
		a = append(a, recoveryCoordinatorAction{Name: name, Apply: func(context.Context) error { apply = append(apply, name); return nil }, Verify: func(context.Context) error { verify = append(verify, name); return nil }})
	}
	j, err = w.run(context.Background(), source, a)
	if err != nil || j.State != "complete" || !reflect.DeepEqual(apply, []string{"core"}) || !reflect.DeepEqual(verify, []string{"web", "core"}) {
		t.Fatal(j, err, apply, verify)
	}
}
