//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionBackendObserverFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, intrusionBackendProgram, *[]string) {
	t.Helper()
	s, lock, g := intrusionBackendGuardFixture(t)
	programPath := filepath.Join(s.Config.SystemRoot, "observer-program")
	if err := os.WriteFile(programPath, []byte("private fixture program, never executed\n"), 0700); err != nil {
		t.Fatal(err)
	}
	p, err := intrusionBackendProgramRead(programPath, false)
	if err != nil {
		t.Fatal(err)
	}
	calls := []string{}
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "/usr/bin/systemd-run" {
			return "", nil
		}
		if name != "/usr/bin/systemctl" || len(args) != 3 || args[0] != "show" {
			t.Fatal("nonfixed command", name, args)
		}
		if strings.HasSuffix(args[1], ".timer") {
			return "Id=" + args[1] + "\nActiveState=active\nSubState=waiting\nDropInPaths=\nUnit=" + intrusionBackendObserverUnit(g.ID, g.Attempt) + "\n", nil
		}
		a := intrusionBackendArm{ID: g.ID, Attempt: g.Attempt, Program: p}
		fields := intrusionBackendObserverServiceFixture(s, a)
		keys := []string{}
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		lines := []string{}
		for _, k := range keys {
			lines = append(lines, k+"="+fields[k])
		}
		return strings.Join(lines, "\n") + "\n", nil
	}
	return s, lock, g, p, &calls
}

func intrusionBackendObserverServiceFixture(s *Service, a intrusionBackendArm) map[string]string {
	key, _ := intrusionBackendRecoveryKey(a.ID, a.Attempt)
	return map[string]string{"Id": intrusionBackendObserverUnit(a.ID, a.Attempt), "MainPID": "0", "ControlPID": "0", "ActiveState": "inactive", "ExecStart": "{ path=" + a.Program.Path + " ; argv[]=" + a.Program.Path + " " + intrusionBackendObserverFlag + " " + key + " ; ignore_errors=no ; pid=0 ; }", "InvocationID": "", "DropInPaths": "", "CPUQuotaPerSecUSec": "1s", "MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "TasksMax": "64", "NoNewPrivileges": "yes", "ReadWritePaths": s.Config.SecurityDir, "ProtectSystem": "strict"}
}

func TestIntrusionBackendObserverArmsOnceAndBindsUnitProgram(t *testing.T) {
	s, lock, g, p, calls := intrusionBackendObserverFixture(t)
	a, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || !strings.Contains((*calls)[0], "--on-active=45s") || !strings.Contains((*calls)[0], "--property=MemoryMax=256M") || !strings.Contains((*calls)[0], p.Path+" "+intrusionBackendObserverFlag) {
		t.Fatal("nonfixed independent dispatch", *calls)
	}
	root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	original, err := intrusionBackendObserverRead(root, "arm.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.armIntrusionBackendObserver(context.Background(), lock, g, p); err == nil {
		t.Fatal("same arm restarted")
	}
	after, _ := intrusionBackendObserverRead(root, "arm.json")
	if !bytes.Equal(original, after) || len(*calls) != 3 {
		t.Fatal("original arm or dispatch count changed")
	}
	for name, value := range map[string]string{"MainPID": "99", "ActiveState": "active", "MemoryMax": "0", "NoNewPrivileges": "no", "DropInPaths": "/custom", "ReadWritePaths": "/", "ExecStart": "{ path=/evil ; argv[]=/evil ; }"} {
		t.Run(name, func(t *testing.T) {
			fields := intrusionBackendObserverServiceFixture(s, a)
			fields[name] = value
			if s.intrusionBackendObserverServiceValidate(a, fields, false) == nil {
				t.Fatal("changed fixed unit accepted")
			}
		})
	}
	if _, err = intrusionBackendProgramRead(p.Path, true); err == nil {
		t.Fatal("private test program accepted as installed release")
	}
	for _, key := range []string{"", g.ID, g.ID + ":" + g.ID, "../escape:" + g.Attempt} {
		if _, _, err = intrusionBackendRecoveryKeyParts(key); err == nil {
			t.Fatal("unbound key", key)
		}
	}
}

func TestIntrusionBackendObserverUnknownSubmissionIsNotRetried(t *testing.T) {
	s, lock, g, p, calls := intrusionBackendObserverFixture(t)
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		*calls = append(*calls, "unknown systemd outcome")
		return "", errors.New("lost reply")
	}
	if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p); err == nil {
		t.Fatal("unknown arm succeeded")
	}
	if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p); err == nil {
		t.Fatal("unknown arm repeated")
	}
	if len(*calls) != 1 {
		t.Fatal("systemd-run retried", *calls)
	}
	if _, _, err := s.intrusionBackendGuardPending(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("guard published after unknown arm", err)
	}
}

func TestIntrusionBackendObserverFencesLatePublicationAndPreservesOriginal(t *testing.T) {
	for _, kind := range []string{"not-published", "no-intent", "intent", "partial-guard", "fifo-guard", "orphan-operations"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, p, _ := intrusionBackendObserverFixture(t)
			if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p); err != nil {
				t.Fatal(err)
			}
			raw, _ := intrusionBackendGuardEncode(g)
			if kind == "no-intent" || kind == "intent" {
				stored, err := s.intrusionBackendGuardStore(lock, g)
				if err != nil {
					t.Fatal(err)
				}
				raw = stored
				if kind == "intent" {
					if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
						t.Fatal(err)
					}
				}
			} else if kind == "partial-guard" {
				if err := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("partial evidence"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if kind == "fifo-guard" {
				// A dangling link also proves that presence is not known absence.
				if err := os.Symlink("absent", filepath.Join(s.Config.SecurityDir, intrusionPendingName)); err != nil {
					t.Fatal(err)
				}
			} else if kind == "orphan-operations" {
				if err := os.Mkdir(filepath.Join(s.Config.SecurityDir, intrusionBackendOperations), 0700); err != nil {
					t.Fatal(err)
				}
			}
			lock.Close()
			validate := func(context.Context, intrusionBackendArm) error { return nil } // Component fixture only, never unit acceptance.
			r, err := s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, p, validate)
			if err != nil {
				t.Fatal(err)
			}
			wanted := "needs_attention"
			if kind == "not-published" {
				wanted = "not_published"
			} else if kind == "no-intent" {
				wanted = "prepared_no_dispatch"
			}
			if r.State != wanted {
				t.Fatal("unsafe state classification", r)
			}
			root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			saved, _ := intrusionBackendObserverRead(root, "observation.json")
			again, err := s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, p, validate)
			after, _ := intrusionBackendObserverRead(root, "observation.json")
			if err != nil || again != r || !bytes.Equal(saved, after) {
				t.Fatal("observer replay refreshed receipt", err)
			}
			lock, err = s.intrusionMutationLock()
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if _, err = s.intrusionBackendGuardStore(lock, g); err == nil {
				t.Fatal("late producer published after fence")
			}
			if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err == nil {
				t.Fatal("late producer dispatched after fence")
			}
			if kind == "no-intent" || kind == "intent" {
				_, current, err := s.intrusionBackendGuardPending()
				if err != nil || !bytes.Equal(current, raw) {
					t.Fatal("observer changed original guard", err)
				}
			}
		})
	}
}

func TestIntrusionBackendObserverRejectsCorruptEvidenceAndChangedProgram(t *testing.T) {
	for _, kind := range []string{"arm", "observation", "fence", "program", "boot", "unit"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, p, _ := intrusionBackendObserverFixture(t)
			if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p); err != nil {
				t.Fatal(err)
			}
			root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			validate := func(context.Context, intrusionBackendArm) error { return nil }
			switch kind {
			case "arm", "observation", "fence":
				if err = root.WriteFile(kind+".json", []byte("original incomplete"), 0600); err != nil {
					t.Fatal(err)
				}
			case "program":
				if err = os.WriteFile(p.Path, []byte("changed"), 0700); err != nil {
					t.Fatal(err)
				}
			case "boot":
				if err = os.WriteFile(s.systemPath("/proc/sys/kernel/random/boot_id"), []byte("ffffffff-ffff-ffff-ffff-ffffffffffff\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unit":
				validate = func(context.Context, intrusionBackendArm) error { return errors.New("not original unit") }
			}
			lock.Close()
			if _, err = s.observeIntrusionBackendAt(context.Background(), g.ID, g.Attempt, p, validate); err == nil {
				t.Fatal("unknown evidence accepted")
			}
		})
	}
}

func TestIntrusionBackendObserverArmRejectsExtraFieldsAndForeignBinding(t *testing.T) {
	s, lock, g, p, _ := intrusionBackendObserverFixture(t)
	a, err := s.armIntrusionBackendObserver(context.Background(), lock, g, p)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := intrusionBackendArmEncode(a)
	for _, kind := range []string{"digest", "attempt", "guard", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			var v map[string]any
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("clone")
			}
			switch kind {
			case "digest":
				v["guard_sha256"] = core.Hash("foreign")
			case "attempt":
				v["attempt"] = core.ID()
			case "guard":
				v["guard"].(map[string]any)["attempt"] = core.ID()
			case "unknown":
				v["command"] = "arbitrary"
			}
			bad, _ := intrusionBackendArmEncode(v)
			if _, err := intrusionBackendArmDecode(bad); err == nil {
				t.Fatal("foreign arm accepted")
			}
		})
	}
}
