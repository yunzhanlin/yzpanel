//go:build linux

package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// Constructed historical records: no live daemon, clock or dispatch proof.
func intrusionStartupCaptureRecordFixture(t *testing.T) (*Service, intrusionBackendGuard, []byte, *os.Root) {
	t.Helper()
	s, g, guard, current, spec := intrusionStartupGateFixture(t)
	path := filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory, intrusionBackendOperationName(g), spec.Control)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	write := func(name string, v any) []byte {
		raw, err := intrusionBackendGuardEncode(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = intrusionBackendExclusiveWrite(root, name, raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	module, binding, _, err := renderIntrusionStartupGate(g, guard, current, spec)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := intrusionCurrentGateModuleName(spec.Control)
	intent := intrusionStartupGateIntent{3, g.ID, g.Attempt, spec.Control, hardeningJournalDigest(guard), spec, filepath.Join(path, name), core.Hash(string(module)), core.Hash(string(binding)), core.Now()}
	iraw := write("current.intent.json", intent)
	write("lease-spec.json", spec)
	for _, v := range []struct {
		name string
		raw  []byte
	}{{name, module}, {"binding.json", binding}} {
		if err := intrusionBackendExclusiveWrite(root, v.name, v.raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, phase := range []string{"stage", "begin"} {
		praw := write("current-"+phase+".intent.json", intrusionStartupPhaseIntent{1, spec.Control, core.Hash(string(iraw)), phase, core.Now()})
		result := intrusionCurrentGateAction
		if phase == "begin" {
			result = "started"
		}
		reply, _ := json.Marshal(map[string]any{"format": 3, "passed": true, "phase": phase, "result": result, "identity": intrusionCurrentIdentity(spec, intent.ModuleSHA256)})
		write("current-"+phase+".result.json", intrusionCurrentPhaseReply{3, spec.Control, core.Hash(string(iraw)), core.Hash(string(praw)), string(reply), core.Now()})
	}
	frame := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256, ModuleSHA256: intent.ModuleSHA256, Phase: "checked", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start, Rows: []intrusionCurrentTicket{}, Wire: current.Timing}
	wire, _ := json.Marshal(frame.Wire)
	bans, err := intrusionLiveBansDecode(wire, spec.Manager.PID, spec.Manager.Start)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range bans {
		end := 1700000000 + float64(b.Duration)
		if b.Duration == -1 {
			end = float64(0x7fffffffffff)
		}
		frame.Rows = append(frame.Rows, intrusionCurrentTicket{IP: b.Address.String(), Object: uint64(i + 1), Start: 1700000000, Duration: b.Duration, End: end, Banned: true, BanCount: 1})
	}
	static := intrusionCurrentStatic{1, spec.Manager.PID, spec.Manager.Start, spec.Version, []string{intrusionLegacyAction, intrusionCurrentGateAction}, intrusionCurrentIdentity(spec, intent.ModuleSHA256), spec.Legacy, map[string]int{"maxretry": current.Settings["max_retry"], "findtime": current.Settings["find_time_minutes"] * 60, "bantime": current.Settings["ban_time_minutes"] * 60, "maxmatches": current.MaxMatches}, current.JournalMatch, current.FilterMetadata}
	write("snapshot.json", intrusionStartupCapture{1, hardeningJournalDigest(guard), intent.ModuleSHA256, frame, current, static, core.Now()})
	return s, g, guard, root
}

func TestIntrusionStartupCaptureHistoricalProofCannotRefreshDispatch(t *testing.T) {
	for _, kind := range []string{"complete", "partial-result", "missing-result", "wrong-format", "source-change", "wrong-snapshot", "invalid-ticket", "fifo", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			s, g, guard, root := intrusionStartupCaptureRecordFixture(t)
			change := func(name string, fn func(map[string]any)) {
				p := filepath.Join(root.Name(), name)
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				var v map[string]any
				if json.Unmarshal(raw, &v) != nil {
					t.Fatal("fixture")
				}
				fn(v)
				b, _ := json.Marshal(v)
				praw := []byte(string(b) + "\n")
				if err = os.WriteFile(p, praw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "partial-result":
				if err := os.WriteFile(filepath.Join(root.Name(), "current-stage.result.json"), []byte("{partial"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-result":
				if err := os.Remove(filepath.Join(root.Name(), "current-begin.result.json")); err != nil {
					t.Fatal(err)
				}
			case "wrong-format":
				change("current-stage.result.json", func(v map[string]any) { v["Format"] = 2 })
			case "source-change":
				if err := os.WriteFile(filepath.Join(root.Name(), "binding.json"), []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-snapshot":
				change("snapshot.json", func(v map[string]any) { v["module_sha256"] = core.Hash("other") })
			case "invalid-ticket":
				change("snapshot.json", func(v map[string]any) { v["frame"].(map[string]any)["rows"] = nil })
			case "fifo":
				p := filepath.Join(root.Name(), "current-stage.result.json")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown":
				if err := os.WriteFile(filepath.Join(root.Name(), "other.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			err := s.validateIntrusionStartupCaptureRecords(root, g, guard)
			if (err == nil) != (kind == "complete") {
				t.Fatal("wrong historical proof admission", err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("historical validation changed originals")
			}
		})
	}
}
