//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func intrusionDetachChainFixtureResult(t *testing.T, s *Service, g intrusionBackendGuard) []byte {
	t.Helper()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	decision, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := intrusionTargetDetachDecisionDecode(decision, g)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	chain, e := intrusionReadDetachResumeChain(root, base, d, hardeningJournalDigest(decision))
	if e != nil || len(chain.Nodes) == 0 {
		t.Fatal(e)
	}
	last := chain.Nodes[len(chain.Nodes)-1]
	var m map[string]any
	json.Unmarshal(intrusionDetachFixtureResult(t, base, g), &m)
	m["format"] = 2
	m["resume"] = map[string]any{"control_id": last.Intent.ControlID, "intent_sha256": last.SHA256}
	encoded, _ := json.Marshal(m)
	return append(encoded, '\n')
}

// Construct sealed records only; no native caller or installed control proof.
func intrusionDetachChainRecords(t *testing.T, s *Service, g intrusionBackendGuard, n int) {
	t.Helper()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	root, e := os.OpenRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	raw, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := intrusionTargetDetachDecisionDecode(raw, g)
	if e != nil {
		t.Fatal(e)
	}
	for sequence := 1; sequence <= n; sequence++ {
		chain, e := intrusionReadDetachResumeChain(root, base, d, hardeningJournalDigest(raw))
		if e != nil {
			t.Fatalf("constructed chain before slot %d, decision At=%s: %v", sequence, d.At, e)
		}
		// These are constructed records, not a real publication or clock
		// observation. Keep them deterministic even when wall time changes.
		start, e := time.Parse(time.RFC3339Nano, d.At)
		if e != nil {
			t.Fatal(e)
		}
		intent := intrusionTargetDetachResumeIntent{Format: 1, ID: g.ID, Attempt: g.Attempt, ControlID: fmt.Sprintf("%032x", sequence), DecisionSHA256: hardeningJournalDigest(raw), CurrentPhaseSHA256: strings.Repeat("a", 64), NetNS: d.NetNS, At: start.Add(time.Duration(sequence) * time.Nanosecond).UTC().Format(time.RFC3339Nano)}
		if sequence > 1 {
			prior := chain.Nodes[sequence-2]
			intent.Format = 2
			intent.Sequence = sequence
			intent.PreviousControlID = prior.Intent.ControlID
			intent.PreviousSHA256 = prior.SHA256
		}
		leaf, e := intrusionDetachResumeName(sequence)
		if e != nil {
			t.Fatal(e)
		}
		encoded, e := intrusionBackendGuardEncode(intent)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(root, leaf, encoded); e != nil {
			t.Fatal(e)
		}
	}
}

func TestIntrusionTargetDetachResumeChainExplicitSuccessor(t *testing.T) {
	s, lock, g, raw, st := intrusionDetachResumeFixture(t, "empty")
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	run := s.Config.Run
	calls := 0
	before := intrusionCleanupObservationFiles(t, s)
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && len(args) >= 5 && args[0] == "set" && args[1] == "sshd" && args[2] == "action" && args[3] == "nftables" && (args[4] == "_panel_resume_detach" || args[4] == "_panel_continue_detach") {
			calls++
			if calls < 3 {
				return "", errors.New("fixture interrupted control before RPC effect")
			}
			var options map[string]string
			if len(args) != 6 || args[4] != "_panel_continue_detach" || json.Unmarshal([]byte(args[5]), &options) != nil || len(options) != 1 || options["control"] != strings.Repeat("9", 32) {
				t.Fatal("not exact successor RPC", args)
			}
			st.Actions.Actions = st.Actions.Actions[:1]
			st.Actions.Recipes = st.Actions.Recipes[:1]
			if e := os.WriteFile(filepath.Join(base, "target-detach.result.json"), intrusionDetachChainFixtureResult(t, s, g), 0600); e != nil {
				t.Fatal(e)
			}
			return "", errors.New("fixture lost final reply")
		}
		return run(ctx, name, args...)
	}
	controls := []string{strings.Repeat("e", 32), strings.Repeat("f", 32), strings.Repeat("9", 32)}
	saved := map[string]string{}
	for i, control := range controls {
		o, e := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
		o.Close()
		if i < 2 && e == nil {
			t.Fatal("interrupted control reported completed")
		}
		if i == 2 && (e != nil || o.State != "confirmed_current_detached" || len(o.ResumeChain) != 3 || o.Resume.ControlID != control || o.Current.HistoricalCommitConfirmed) {
			t.Fatal("explicit latest control did not preserve unknown history", e, o.State)
		}
		for p, v := range saved {
			if intrusionCleanupObservationFiles(t, s)[p] != v {
				t.Fatal("prior control changed", p)
			}
		}
		saved = intrusionCleanupObservationFiles(t, s)
	}
	for _, control := range controls {
		o, e := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
		o.Close()
		if e == nil || calls != 3 {
			t.Fatal("old control replayed", e, calls)
		}
	}
	after := intrusionCleanupObservationFiles(t, s)
	for p, v := range before {
		if after[p] != v {
			t.Fatal("original decision/history changed", p)
		}
	}
}

func TestIntrusionTargetDetachResumeChainClosedInventory(t *testing.T) {
	for _, kind := range []string{"gap", "alias", "overflow", "prev-sha", "prev-control", "sequence", "duplicate", "time-backwards", "symlink", "hardlink", "fifo", "mode", "inventory-cap"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, _ := intrusionDetachResumeFixture(t, "empty")
			intrusionDetachChainRecords(t, s, g, 3)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			second := filepath.Join(base, "target-detach.resume-02.json")
			first := filepath.Join(base, "target-detach.resume.json")
			if kind == "gap" {
				if e := os.Remove(second); e != nil {
					t.Fatal(e)
				}
			} else if kind == "alias" {
				if e := os.Rename(second, filepath.Join(base, "target-detach.resume-2.json")); e != nil {
					t.Fatal(e)
				}
			} else if kind == "overflow" {
				if e := os.WriteFile(filepath.Join(base, "target-detach.resume-17.json"), []byte("retained"), 0600); e != nil {
					t.Fatal(e)
				}
			} else if kind == "symlink" || kind == "hardlink" || kind == "fifo" {
				if e := os.Remove(second); e != nil {
					t.Fatal(e)
				}
				var e error
				switch kind {
				case "symlink":
					e = os.Symlink(first, second)
				case "hardlink":
					e = os.Link(first, second)
				case "fifo":
					e = unix.Mkfifo(second, 0600)
				}
				if e != nil {
					t.Fatal(e)
				}
			} else if kind == "mode" {
				if e := os.Chmod(second, 0644); e != nil {
					t.Fatal(e)
				}
			} else if kind == "inventory-cap" {
				for i := 0; i < 65; i++ {
					if e := os.WriteFile(filepath.Join(base, fmt.Sprintf("retained-other-%02d", i)), []byte("original"), 0600); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				data, e := os.ReadFile(second)
				if e != nil {
					t.Fatal(e)
				}
				var v intrusionTargetDetachResumeIntent
				json.Unmarshal(data, &v)
				switch kind {
				case "prev-sha":
					v.PreviousSHA256 = strings.Repeat("f", 64)
				case "prev-control":
					v.PreviousControlID = strings.Repeat("f", 32)
				case "sequence":
					v.Sequence = 3
				case "duplicate":
					v.ControlID = v.PreviousControlID
				case "time-backwards":
					v.At = g.StartedAt
				}
				encoded, _ := intrusionBackendGuardEncode(v)
				if e = os.WriteFile(second, encoded, 0600); e != nil {
					t.Fatal(e)
				}
			}
			before := intrusionCleanupObservationFiles(t, s)
			o, e := s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
			o.Close()
			if e == nil {
				t.Fatal("ambiguous chain accepted")
			}
			a, _ := json.Marshal(before)
			b, _ := json.Marshal(intrusionCleanupObservationFiles(t, s))
			if string(a) != string(b) {
				t.Fatal("refusal changed original records")
			}
		})
	}
}

func TestIntrusionTargetDetachResumeChainCapacity(t *testing.T) {
	s, lock, g, raw, _ := intrusionDetachResumeFixture(t, "empty")
	intrusionDetachChainRecords(t, s, g, 16)
	o, e := s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
	if e != nil {
		t.Fatal(e)
	}
	if len(o.ResumeChain) != 16 || o.State != "current_registered_result_unknown" {
		t.Fatal("full bounded chain", o.State)
	}
	o.Close()
	before := intrusionCleanupObservationFiles(t, s)
	o, e = s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, strings.Repeat("a", 32))
	o.Close()
	if e == nil {
		t.Fatal("capacity silently expanded")
	}
	a, _ := json.Marshal(before)
	b, _ := json.Marshal(intrusionCleanupObservationFiles(t, s))
	if string(a) != string(b) {
		t.Fatal("capacity refusal changed originals")
	}
}

func TestIntrusionTargetDetachResumeChainPriorInodeReplacement(t *testing.T) {
	for _, sequence := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(sequence), func(t *testing.T) {
			s, lock, g, raw, st := intrusionDetachResumeFixture(t, "empty")
			intrusionDetachChainRecords(t, s, g, 3)
			leaf, _ := intrusionDetachResumeName(sequence)
			p := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), leaf)
			before, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			changed := false
			st.BeforeActions = func(_ int) {
				if !changed {
					changed = true
					if e = os.WriteFile(p+".swap", before, 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.Rename(p+".swap", p); e != nil {
						t.Fatal(e)
					}
				}
			}
			o, e := s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
			o.Close()
			if e == nil || !changed {
				t.Fatal("same-byte prior control replacement accepted")
			}
		})
	}
}
