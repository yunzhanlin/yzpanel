//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestIntrusionBackendHistoryEmptyAndEveryOrphanRootFailClosed(t *testing.T) {
	for _, base := range intrusionBackendHistoryDirectories {
		for _, kind := range []string{"empty-directory", "partial-file", "fifo", "symlink", "unsafe-directory", "unknown-child"} {
			t.Run(base+"/"+kind, func(t *testing.T) {
				s, _, _ := intrusionBackendGuardFixture(t)
				if err := s.intrusionBackendHistoryAdmission(); err != nil {
					t.Fatal("empty inventory", err)
				}
				path := filepath.Join(s.Config.SecurityDir, base)
				var err error
				switch kind {
				case "partial-file":
					err = os.WriteFile(path, []byte("unknown partial history"), 0600)
				case "fifo":
					err = unix.Mkfifo(path, 0600)
				case "symlink":
					err = os.Symlink("absent", path)
				default:
					err = os.Mkdir(path, 0700)
					if err == nil && kind == "unsafe-directory" {
						err = os.Chmod(path, 0777)
					}
					if err == nil && kind == "unknown-child" {
						err = os.WriteFile(filepath.Join(path, "unknown"), nil, 0600)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
				if s.intrusionBackendHistoryAdmission() == nil {
					t.Fatal("orphan ignored")
				}
				if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
					t.Fatal("readonly gate repaired evidence")
				}
			})
		}
	}
}

func TestIntrusionBackendHistoryExactNewArmOnlyUnderOriginalLock(t *testing.T) {
	for _, kind := range []string{"exact", "no-lock", "other-guard", "other-attempt", "fenced", "extra-file", "other-observer"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, program, _ := intrusionBackendObserverFixture(t)
			if _, err := s.armIntrusionBackendObserver(context.Background(), lock, g, program); err != nil {
				t.Fatal(err)
			}
			raw, _ := intrusionBackendGuardEncode(g)
			path := filepath.Join(s.Config.SecurityDir, intrusionBackendRecoveryDirectory, intrusionBackendOperationName(g))
			switch kind {
			case "no-lock":
				lock = nil
			case "other-guard":
				raw = append(raw, ' ')
			case "other-attempt":
				g.Attempt = core.ID()
			case "fenced", "extra-file":
				leaf := "fence.json"
				if kind == "extra-file" {
					leaf = "unknown.json"
				}
				if err := os.WriteFile(filepath.Join(path, leaf), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "other-observer":
				if err := os.Mkdir(filepath.Join(filepath.Dir(path), core.ID()+"-"+core.ID()), 0700); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if s.intrusionBackendHistoryAdmission() == nil {
				t.Fatal("general gate allowed unclosed arm")
			}
			err := s.intrusionBackendNewGuardHistoryAdmission(lock, g, raw)
			if (err == nil) != (kind == "exact") {
				t.Fatal("wrong exact arm admission", err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("arm admission wrote history")
			}
		})
	}
}

// Only the reusable owned Debian12 QA can opt in. This observes the already
// closed M517 original, NEVER invokes its successful producer, modifies its
// files, restarts its services or accesses the native control/SQL interfaces.
// Corruptions below affect fresh in-memory copies only, not original evidence.
func TestIntrusionBackendHistoryOwnedClosedOriginalReadonly(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M519_HISTORY") != "debian12-closed-original-readonly" {
		t.Skip("fixed owned historical readonly qualification")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" {
		t.Fatal("wrong owned boot", err)
	}
	machine, err := os.ReadFile("/etc/machine-id")
	if err != nil || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" {
		t.Fatal("wrong owned machine", err)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: "/var/lib/panel-m511-qa/m512-normal-control-v1/security"})
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("history executed command")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	one, err := s.intrusionBackendHistoryImageRead()
	if err != nil {
		t.Fatal(err)
	}
	id := "05fbebe65150c377b5f202fa87804375"
	op := id + "-92e8d3ec6702deaf39bf266d954a34bc"
	terminal := intrusionBackendTerminals + "/" + id + ".json"
	if hardeningJournalDigest(one.Data[terminal]) != "c61389a9fd932b103266e5febd332ea072e14764348e2d6ccc29ed8accde2eec" {
		t.Fatal("original terminal changed")
	}
	if err = s.intrusionBackendHistoryAdmission(); err != nil {
		t.Fatal("original fully closed recovery rejected", err)
	}
	// The pending latch is separate; none was recreated by admission.
	if _, err = os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionPendingName)); !os.IsNotExist(err) {
		t.Fatal("original pending was recreated", err)
	}
	opbase := intrusionBackendOperations + "/" + op + "/"
	module := intrusionBackendTicketDirectory + "/" + op + "/"
	cases := []string{"terminal-missing", "terminal-partial", "terminal-stage", "other-attempt", "second-attempt", "orphan-other-operation", "unexpected-source", "intent-gap", "intent-after-recovery", "intent-other-guard", "binding", "old-source", "old-origin", "missing-stage-intent", "missing-transfer-intent"}
	for name, pin := range one.Pins {
		if pin.Exists && name != terminal {
			cases = append(cases, "missing:"+name)
		}
		if pin.Exists && strings.HasPrefix(name, intrusionRejoinDirectory+"/"+op+"/") && !strings.HasSuffix(name, "/") {
			cases = append(cases, "changed-pin:"+name)
		}
	}
	for _, kind := range cases {
		t.Run(kind, func(t *testing.T) {
			v := intrusionBackendHistoryImage{map[string]intrusionRejoinPin{}, map[string][]byte{}}
			for name, p := range one.Pins {
				v.Pins[name] = p
			}
			for name, raw := range one.Data {
				v.Data[name] = bytes.Clone(raw)
			}
			switch {
			case strings.HasPrefix(kind, "missing:"):
				delete(v.Pins, strings.TrimPrefix(kind, "missing:"))
			case strings.HasPrefix(kind, "changed-pin:"):
				name := strings.TrimPrefix(kind, "changed-pin:")
				p := v.Pins[name]
				p.Inode++
				v.Pins[name] = p
			default:
				switch kind {
				case "terminal-missing":
					delete(v.Pins, terminal)
					delete(v.Data, terminal)
				case "terminal-partial":
					v.Data[terminal] = v.Data[terminal][:30]
				case "terminal-stage":
					name := intrusionBackendTerminals + "/.backend-terminal-" + core.ID() + ".tmp"
					v.Pins[name] = intrusionRejoinPin{Label: name, Exists: true}
				case "other-attempt":
					v.Data[terminal] = bytes.ReplaceAll(v.Data[terminal], []byte("92e8d3ec6702deaf39bf266d954a34bc"), []byte(core.ID()))
				case "second-attempt", "orphan-other-operation":
					other := id
					if kind == "orphan-other-operation" {
						other = core.ID()
					}
					name := intrusionBackendOperations + "/" + other + "-" + core.ID() + "/"
					v.Pins[name] = intrusionRejoinPin{Label: name, Exists: true}
				case "unexpected-source":
					name := module + "later.py"
					v.Pins[name] = intrusionRejoinPin{Label: name, Exists: true}
				case "intent-gap", "missing-stage-intent":
					delete(v.Pins, opbase+intrusionBackendIntentName(0))
				case "missing-transfer-intent":
					delete(v.Pins, opbase+intrusionBackendIntentName(1))
				case "intent-after-recovery", "intent-other-guard":
					name := opbase + intrusionBackendIntentName(1)
					var intent intrusionBackendIntent
					if json.Unmarshal(v.Data[name], &intent) != nil {
						t.Fatal("original intent")
					}
					if kind == "intent-after-recovery" {
						intent.At = "2099-01-01T00:00:00Z"
					} else {
						intent.GuardSHA256 = core.Hash("other")
					}
					v.Data[name], _ = intrusionBackendGuardEncode(intent)
				case "binding":
					v.Data[module+"binding.json"] = []byte("{}\n")
				case "old-source":
					v.Data[module+"ticket-action.py"] = append(v.Data[module+"ticket-action.py"], []byte("# changed\n")...)
				case "old-origin":
					v.Data[module+"target-origin.json"] = []byte("{}\n")
				}
			}
			if intrusionBackendHistoryValidate(v) == nil {
				t.Fatal("incomplete history admitted", kind)
			}
		})
	}
	two, err := s.intrusionBackendHistoryImageRead()
	if err != nil || !reflect.DeepEqual(one, two) {
		t.Fatal("original history changed", err)
	}
	t.Logf("original terminal and %d pinned items unchanged; %d in-memory negative cases; no original producer/service/native/SQL action", len(one.Pins), len(cases))
}
