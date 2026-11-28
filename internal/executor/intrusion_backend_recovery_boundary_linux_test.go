//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func intrusionReceiptFixture(t *testing.T, g intrusionBackendGuard, b intrusionTicketBinding) []byte {
	t.Helper()
	rows := []map[string]any{}
	for i, ip := range []string{"127.0.0.3", "2001:db8::3"} {
		rows = append(rows, map[string]any{"ip": ip, "object": 100 + i, "start": 1.5, "end": 601.5, "duration": 600, "bancount": 1, "epoch": 0, "banned": 8, "restored": 0})
	}
	raw, err := json.Marshal(map[string]any{"format": 1, "id": g.ID, "attempt": g.Attempt, "guard_sha256": b.GuardSHA256, "module_sha256": b.ModuleSHA256, "state": "needs_attention", "tickets": rows, "completed": []string{"127.0.0.3"}, "dispatching": nil, "error": map[string]any{"type": "builtins.ValueError", "message": "fixture interrupted", "message_bytes": len("fixture interrupted"), "message_sha256": hardeningJournalDigest([]byte("fixture interrupted")), "message_truncated": false, "errno": nil}})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func intrusionRecoveryBoundaryFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g, raw, program, b := intrusionTicketPublicationFixture(t)
	if err := s.intrusionBackendIntentStore(lock, g, raw, "transfer"); err != nil {
		t.Fatal(err)
	}
	root, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	err = intrusionBackendExclusiveWrite(root, "ticket-handoff.json", intrusionReceiptFixture(t, g, b))
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	// Construct only the immutable history consumed by this boundary fixture.
	// The independent observer and its real clock/timer remain separately
	// qualified in their own tests and the owned native journeys. Do not make
	// every unrelated negative fixture depend on a new wall-clock observation.
	lock.Close()
	recovery, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		t.Fatal(err)
	}
	armBytes, err := intrusionBackendObserverRead(recovery, "arm.json")
	if err != nil {
		t.Fatal(err)
	}
	arm, err := intrusionBackendArmDecode(armBytes)
	if err != nil {
		t.Fatal(err)
	}
	created, err := time.Parse(time.RFC3339, arm.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	for index, state := range []string{"fenced", "needs_attention"} {
		leaf := "fence.json"
		if index == 1 {
			leaf = "observation.json"
		}
		record := intrusionBackendObserverRecord{Format: 1, ID: g.ID, Attempt: g.Attempt, GuardSHA256: arm.GuardSHA256, ProgramSHA256: program.SHA256, State: state, At: created.Add(time.Duration(index+1) * time.Second).UTC().Format(time.RFC3339)}
		encoded, e := intrusionBackendArmEncode(record)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = intrusionBackendObserverRecordDecode(encoded, arm, state); e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(recovery, leaf, encoded); e != nil {
			t.Fatal(e)
		}
	}
	recovery.Close()
	lock, err = s.intrusionMutationLockContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	s, lock, g, raw, st := intrusionPhaseUseFixture(t, s, lock, g, raw, "staged")
	return s, lock, g, raw, st
}

func TestIntrusionBackendRecoveryBoundaryDoesNotReplayHistoricalBans(t *testing.T) {
	for _, kind := range []string{"all-naturally-expired", "new-current-address"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionRecoveryBoundaryFixture(t)
			drop := func(raw []byte) []byte {
				lines := []string{}
				for _, line := range strings.Split(string(raw), "\n") {
					if !strings.Contains(line, " -s ") {
						lines = append(lines, line)
					}
				}
				return []byte(strings.Join(lines, "\n"))
			}
			st.Save6 = drop(st.Save6)
			var doc map[string][]map[string]any
			if json.Unmarshal(st.Ruleset, &doc) != nil {
				t.Fatal("fixture")
			}
			objects := []map[string]any{}
			for _, object := range doc["nftables"] {
				item, ok := object["rule"].(map[string]any)
				encoded, _ := json.Marshal(item)
				if ok && item["chain"] == "f2b-sshd" && bytes.Contains(encoded, []byte(`"REJECT"`)) {
					if kind == "new-current-address" && item["family"] == "ip" {
						b, _ := json.Marshal(object)
						b = bytes.ReplaceAll(b, []byte("127.0.0.3"), []byte("127.0.0.9"))
						var replacement map[string]any
						json.Unmarshal(b, &replacement)
						objects = append(objects, replacement)
					}
					continue
				}
				objects = append(objects, object)
			}
			doc["nftables"] = objects
			st.Ruleset = intrusionNftEncode(t, doc)
			if kind == "all-naturally-expired" {
				st.Save4 = drop(st.Save4)
				st.Timing.Bans = []string{}
			} else {
				st.Save4 = bytes.ReplaceAll(st.Save4, []byte("127.0.0.3"), []byte("127.0.0.9"))
				st.Timing.Bans = []string{strings.Replace(g.Kernel.CurrentTiming.Bans[0], "127.0.0.3", "127.0.0.9", 1)}
			}
			boundary, err := s.readIntrusionBackendRecoveryBoundary(context.Background(), lock, g, raw)
			if err != nil {
				t.Fatal("current valid bans rejected", err)
			}
			defer boundary.Close()
			if len(boundary.Receipt.Tickets) != 2 || len(boundary.Phase.Live.Timing.Bans) != len(st.Timing.Bans) || len(boundary.Phase.Kernel.TargetBans) != 0 {
				t.Fatal("historical rows used as current input")
			}
		})
	}
}

func TestIntrusionBackendRecoveryBoundaryReadsCurrentPhaseAndHoldsLease(t *testing.T) {
	s, lock, g, raw, st := intrusionRecoveryBoundaryFixture(t)
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "ticket-handoff.json")
	before, _ := os.ReadFile(path)
	stat, _ := os.Stat(path)
	boundary, err := s.readIntrusionBackendRecoveryBoundary(context.Background(), lock, g, raw)
	if err != nil {
		t.Fatal(err)
	}
	if boundary.Phase.Phase != "staged" || len(boundary.Phase.Live.Timing.Bans) != 2 || len(boundary.Phase.Kernel.TargetBans) != 0 || st.Kernels != 2 || st.Snapshots != 2 || boundary.ReceiptSHA256 != hardeningJournalDigest(before) {
		t.Fatal("incomplete current boundary")
	}
	held, err := os.Open(filepath.Join(filepath.Dir(path), "dispatch.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if unix.Flock(int(held.Fd()), unix.LOCK_SH|unix.LOCK_NB) == nil {
		t.Fatal("returned boundary did not retain original EX")
	}
	if err = boundary.Close(); err != nil {
		t.Fatal(err)
	}
	if err = unix.Flock(int(held.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	unix.Flock(int(held.Fd()), unix.LOCK_UN)
	after, _ := os.ReadFile(path)
	again, _ := os.Stat(path)
	if !bytes.Equal(before, after) || !os.SameFile(stat, again) || stat.ModTime() != again.ModTime() {
		t.Fatal("read rewrote receipt")
	}
	intents, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil || len(intents) != 2 {
		t.Fatal("read wrote intent", err)
	}
}

func TestIntrusionBackendRecoveryBoundaryRefusesUnknownOrChangedEvidence(t *testing.T) {
	for _, kind := range []string{"missing-fence", "missing-observation", "unknown-receipt", "missing-receipt", "changed-program", "retire-intent", "active-SH", "runtime-change", "receipt-during-read", "fence-during-read", "replaced-lock-during-read"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionRecoveryBoundaryFixture(t)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			recovery := filepath.Join(s.Config.SecurityDir, intrusionBackendRecoveryDirectory, intrusionBackendOperationName(g))
			ctx := context.Background()
			var closeSH *os.File
			switch kind {
			case "missing-fence":
				os.Remove(filepath.Join(recovery, "fence.json"))
			case "missing-observation":
				os.Remove(filepath.Join(recovery, "observation.json"))
			case "unknown-receipt":
				os.WriteFile(filepath.Join(base, "ticket-handoff.json"), []byte("{}\n"), 0600)
			case "missing-receipt":
				os.Remove(filepath.Join(base, "ticket-handoff.json"))
			case "changed-program":
				a, _ := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
				os.WriteFile(a.Program.Path, []byte("changed\n"), 0700)
			case "retire-intent":
				op, _, _ := s.intrusionBackendOperationRoot(g, false)
				data, _ := intrusionBackendGuardEncode(intrusionBackendIntent{Format: 1, ID: g.ID, Attempt: g.Attempt, GuardSHA256: hardeningJournalDigest(raw), Step: "retire", At: g.StartedAt})
				intrusionBackendExclusiveWrite(op, "03-retire.intent.json", data)
				op.Close()
			case "active-SH":
				closeSH = intrusionTicketTestSH(t, s, g)
				defer closeSH.Close()
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 60*time.Millisecond)
				defer cancel()
			case "runtime-change":
				st.BeforeActions = func(n int) {
					if n == 2 {
						st.Actions.Actions = append(st.Actions.Actions, "foreign")
					}
				}
			default:
				st.BeforeActions = func(n int) {
					if n != 2 {
						return
					}
					switch kind {
					case "receipt-during-read":
						os.WriteFile(filepath.Join(base, "ticket-handoff.json"), []byte("{}\n"), 0600)
					case "fence-during-read":
						os.WriteFile(filepath.Join(recovery, "fence.json"), []byte("{}\n"), 0600)
					case "replaced-lock-during-read":
						os.Remove(filepath.Join(base, "dispatch.lock"))
						os.WriteFile(filepath.Join(base, "dispatch.lock"), nil, 0600)
					}
				}
			}
			boundary, err := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
			if err == nil {
				boundary.Close()
				t.Fatal("changed/unknown evidence admitted")
			}
			if closeSH != nil {
				closeSH.Close()
			}
			file, e := os.Open(filepath.Join(base, "dispatch.lock"))
			if e == nil {
				defer file.Close()
				if unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
					t.Fatal("failed boundary leaked EX")
				}
			}
		})
	}
}

func TestIntrusionBackendRecoveryReceiptStrictShape(t *testing.T) {
	_, _, g, _, _, b := intrusionTicketPublicationFixture(t)
	raw := intrusionReceiptFixture(t, g, b)
	if _, err := intrusionTicketReceiptDecode(raw, g, b); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"unknown-key", "alias", "duplicate", "missing-dispatching", "foreign-module", "foreign-job", "unordered-completed", "duplicate-object", "foreign-ip", "zero-duration", "unknown-banned", "unknown-error", "wrong-cause-digest"} {
		t.Run(kind, func(t *testing.T) {
			var value map[string]any
			json.Unmarshal(raw, &value)
			switch kind {
			case "unknown-key":
				value["native_command"] = "anything"
			case "alias":
				value["State"] = value["state"]
				delete(value, "state")
			case "missing-dispatching":
				delete(value, "dispatching")
			case "foreign-module":
				value["module_sha256"] = hardeningJournalDigest([]byte("foreign"))
			case "foreign-job":
				value["id"] = g.Attempt
			case "unordered-completed":
				value["completed"] = []string{"2001:db8::3"}
			case "duplicate-object":
				value["tickets"].([]any)[1].(map[string]any)["object"] = float64(100)
			case "foreign-ip":
				value["tickets"].([]any)[0].(map[string]any)["ip"] = "192.0.2.10"
			case "zero-duration":
				value["tickets"].([]any)[0].(map[string]any)["duration"] = 0
			case "unknown-banned":
				value["tickets"].([]any)[0].(map[string]any)["banned"] = 9
			case "unknown-error":
				value["error"].(map[string]any)["command"] = "anything"
			case "wrong-cause-digest":
				value["error"].(map[string]any)["message_sha256"] = hardeningJournalDigest([]byte("foreign"))
			}
			changed, _ := json.Marshal(value)
			if kind == "duplicate" {
				changed = bytes.Replace(raw, []byte(`"state":`), []byte(`"state":"applying","state":`), 1)
			}
			if _, err := intrusionTicketReceiptDecode(changed, g, b); err == nil {
				t.Fatal("unknown receipt shape admitted")
			}
		})
	}
}
