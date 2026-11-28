//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionRejoinCheckpointFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionRejoinCheckpoint) {
	t.Helper()
	s, lock, g, raw, _ := intrusionDetachCurrentFixture(t, "empty", "empty", 0)
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	current := p.Observation
	current.Legacy.PID = "9876"
	current.Legacy.ProcessStart = "9876543"
	current.Timing = g.Kernel.CurrentTiming
	current.Timing.PID, current.Timing.ProcessStart = current.Legacy.PID, current.Legacy.ProcessStart
	k := g.Kernel
	for _, pair := range []struct {
		source *[]byte
		family string
	}{{&k.SaveIPv4, "ip"}, {&k.SaveIPv6, "ip6"}} {
		lines := strings.Split(string(*pair.source), "\n")
		out := []string{}
		for _, line := range lines {
			if strings.HasPrefix(line, "-A f2b-sshd -s ") {
				out = append(out, line)
			}
			out = append(out, line)
		}
		*pair.source = []byte(strings.Join(out, "\n"))
	}
	var doc map[string][]map[string]json.RawMessage
	if json.Unmarshal(k.NftRuleset, &doc) != nil {
		t.Fatal("fixture NFT")
	}
	items := []map[string]json.RawMessage{}
	for i, item := range doc["nftables"] {
		if rawRule := item["rule"]; rawRule != nil {
			r, e := intrusionDuplicateNftItem(rawRule)
			if e != nil {
				t.Fatal(e)
			}
			if r["table"] == "filter" && r["chain"] == "f2b-sshd" && len(r["expr"].([]any)) == 3 {
				r["handle"] = json.Number(strconv.Itoa(100000 + i))
				b, _ := json.Marshal(r)
				items = append(items, map[string]json.RawMessage{"rule": b})
			}
		}
		items = append(items, item)
	}
	doc["nftables"] = items
	k.NftRuleset, _ = json.Marshal(doc)
	model, op, e := intrusionRejoinModel(intrusionRejoinImageOf(k), current, p.TargetPolicy.Table)
	if e != nil {
		t.Fatal(e)
	}
	module, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer module.Close()
	history, e := s.readIntrusionRejoinHistory(module, g, raw)
	if e != nil {
		t.Fatal(e)
	}
	pins, e := s.intrusionRejoinOriginalPins(g, raw, history)
	if e != nil {
		t.Fatal(e)
	}
	d := history.Decision
	handoff := ""
	for _, pin := range pins {
		if pin.Label == "module/ticket-handoff.json" {
			handoff = pin.SHA256
		}
	}
	cp := intrusionRejoinCheckpoint{Format: 1, ID: g.ID, Attempt: g.Attempt, ControlID: core.ID(), Operation: op, GuardSHA256: hardeningJournalDigest(raw), DecisionSHA256: history.DecisionSHA256, ArmSHA256: d.ArmSHA256, FenceSHA256: d.FenceSHA256, ObservationSHA256: d.ObservationSHA256, HandoffSHA256: handoff, OriginalResultState: history.ResultState, OriginalResultSHA256: history.ResultSHA256, Current: current, Manager: intrusionRejoinManagerIdentity{"fail2ban.service", current.Legacy.PID, current.Legacy.ProcessStart, core.ID(), "/system.slice/fail2ban.service"}, Image: intrusionRejoinImageOf(k), Model: model, OriginalPins: pins, PriorPins: []intrusionRejoinPin{}, NetNS: d.NetNS, Generation: 50, At: time.Now().UTC().Format(time.RFC3339Nano)}
	return s, lock, g, raw, cp
}
func TestIntrusionRejoinCheckpointBindsCompleteCurrentAndHistory(t *testing.T) {
	_, _, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	body, e := intrusionBackendGuardEncode(cp)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = intrusionRejoinCheckpointDecode(body, g, raw, cp.ControlID); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"guard", "id", "attempt", "control", "manager", "current-process", "timing", "delete-last", "image", "foreign-policy", "operation", "generation", "pin-order", "missing-pins", "time", "extra-field", "noncanonical"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionRejoinCheckpoint
			if json.Unmarshal(body, &v) != nil {
				t.Fatal("clone")
			}
			switch kind {
			case "guard":
				v.GuardSHA256 = strings.Repeat("0", 64)
			case "id":
				v.ID = core.ID()
			case "attempt":
				v.Attempt = core.ID()
			case "control":
				v.ControlID = core.ID()
			case "manager":
				v.Manager.InvocationID = strings.Repeat("0", 32)
			case "current-process":
				v.Current.Legacy.PID = g.Kernel.CurrentTiming.PID
				v.Current.Legacy.ProcessStart = g.Kernel.CurrentTiming.ProcessStart
			case "timing":
				v.Current.Timing.PID = "1"
			case "delete-last":
				v.Model.Removals[0].Handle = v.Model.Removals[0].Retain
			case "image":
				v.Image.Save4 = append(v.Image.Save4, []byte("UNKNOWN\n")...)
			case "foreign-policy":
				v.Image.Save4 = bytes.Replace(v.Image.Save4, []byte(":INPUT ACCEPT"), []byte(":INPUT DROP"), 1)
			case "operation":
				v.Operation = "flush"
			case "generation":
				v.Generation = 0
			case "pin-order":
				v.OriginalPins[0], v.OriginalPins[1] = v.OriginalPins[1], v.OriginalPins[0]
			case "missing-pins":
				v.OriginalPins = nil
			case "time":
				v.At = "2000-01-01T00:00:00Z"
			}
			b, _ := intrusionBackendGuardEncode(v)
			if kind == "extra-field" {
				b = bytes.Replace(b, []byte("{\n"), []byte("{\n\"grant\":true,\n"), 1)
			}
			if kind == "noncanonical" {
				b = append(b, '\n')
			}
			if _, e := intrusionRejoinCheckpointDecode(b, g, raw, cp.ControlID); e == nil {
				t.Fatal("unbound checkpoint", kind)
			}
		})
	}
}

func TestIntrusionRejoinControlUnknownHistoryAndNoReplay(t *testing.T) {
	s, lock, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	parent, e := s.intrusionRejoinRoot(g, true)
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	for _, kind := range []string{"empty-directory", "empty-checkpoint", "partial-checkpoint", "prepared-only", "empty-dispatch", "partial-dispatch", "missing-result", "empty-result", "complete"} {
		t.Run(kind, func(t *testing.T) {
			v := cp
			v.ControlID = core.ID()
			child, _, e := intrusionBackendOpenPrivate(parent, v.ControlID, true)
			if e != nil {
				t.Fatal(e)
			}
			defer child.Close()
			cb, _ := intrusionBackendGuardEncode(v)
			if kind != "empty-directory" {
				b := cb
				if kind == "empty-checkpoint" {
					b = nil
				}
				if kind == "partial-checkpoint" {
					b = []byte("{\n")
				}
				if e = intrusionBackendExclusiveWrite(child, "checkpoint.json", b); e != nil {
					t.Fatal(e)
				}
			}
			if kind != "empty-directory" && kind != "empty-checkpoint" && kind != "partial-checkpoint" && kind != "prepared-only" {
				d := intrusionRejoinDispatch{1, g.ID, g.Attempt, v.ControlID, hardeningJournalDigest(cb), v.Operation, v.Generation, v.At}
				db, _ := intrusionBackendGuardEncode(d)
				saved := db
				if kind == "empty-dispatch" {
					db = nil
				}
				if kind == "partial-dispatch" {
					db = []byte("{")
				}
				if e = intrusionBackendExclusiveWrite(child, "dispatch.json", db); e != nil {
					t.Fatal(e)
				}
				if kind == "empty-result" || kind == "complete" {
					r := intrusionRejoinResult{1, g.ID, g.Attempt, v.ControlID, hardeningJournalDigest(cb), hardeningJournalDigest(saved), "current_legacy_unique_pending_original_recovery", v.Generation + 1, v.Manager, true, v.OriginalResultState, v.OriginalResultSHA256, v.Model.RulesetSHA256, v.At}
					rb, _ := intrusionBackendGuardEncode(r)
					if kind == "empty-result" {
						rb = nil
					}
					if e = intrusionBackendExclusiveWrite(child, "result.json", rb); e != nil {
						t.Fatal(e)
					}
				}
			}
			before, e := intrusionRejoinInventory(parent, "")
			if e != nil {
				t.Fatal(e)
			}
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("reused control RPC")
				return "", nil
			}
			s.Config.Inspect = s.Config.Run
			result, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, v.ControlID)
			if e != nil || (result.Result != nil) != (kind == "complete") || result.MutationSentThisCall || result.OriginalGuardReleased || result.GlobalTerminalWritten {
				t.Fatal(kind, result.State, e)
			}
			after, e := intrusionRejoinInventory(parent, "")
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("readonly re-entry changed original bytes/metadata", e)
			}
		})
	}
}

func TestIntrusionRejoinStoreRejectsUnsafeAndBoundsControls(t *testing.T) {
	s, _, g, _, _ := intrusionRejoinCheckpointFixture(t)
	root, e := s.intrusionRejoinRoot(g, true)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	control := core.ID()
	child, _, e := intrusionBackendOpenPrivate(root, control, true)
	if e != nil {
		t.Fatal(e)
	}
	defer child.Close()
	base := s.intrusionRejoinControlPath(g, control)
	for _, kind := range []string{"symlink", "fifo", "mode", "hardlink", "extra-name"} {
		t.Run(kind, func(t *testing.T) {
			leaf := filepath.Join(base, "checkpoint.json")
			switch kind {
			case "symlink":
				e = os.Symlink("/etc/passwd", leaf)
			case "fifo":
				e = unix.Mkfifo(leaf, 0600)
			case "mode":
				e = os.WriteFile(leaf, nil, 0644)
				if e == nil {
					e = os.Chmod(leaf, 0644)
				}
			case "hardlink":
				e = os.WriteFile(leaf, nil, 0600)
				if e == nil {
					e = os.Link(leaf, filepath.Join(s.Config.SecurityDir, "hold-link"))
				}
			case "extra-name":
				e = os.WriteFile(filepath.Join(base, "extra"), nil, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if kind == "extra-name" {
				if _, e = intrusionRejoinInventory(root, ""); e == nil {
					t.Fatal("unknown history accepted")
				}
			} else {
				if _, _, e = intrusionRejoinRead(child, "checkpoint.json", "checkpoint", 8192); e == nil {
					t.Fatal("unsafe control accepted")
				}
			}
			os.Remove(leaf)
			os.Remove(filepath.Join(s.Config.SecurityDir, "hold-link"))
			os.Remove(filepath.Join(base, "extra"))
		})
	}
	for i := 1; i < intrusionRejoinControlLimit; i++ {
		c, _, e := intrusionBackendOpenPrivate(root, core.ID(), true)
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
	}
	if pins, e := intrusionRejoinInventory(root, ""); e != nil || len(pins) != intrusionRejoinControlLimit*4 {
		t.Fatal("fixed capacity", len(pins), e)
	}
	c, _, e := intrusionBackendOpenPrivate(root, core.ID(), true)
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	if _, e = intrusionRejoinInventory(root, ""); e == nil {
		t.Fatal("over-capacity history accepted")
	}
}
