//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func intrusionDetachFixtureResult(t *testing.T, base string, g intrusionBackendGuard) []byte {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := intrusionTargetDetachDecisionDecode(raw, g)
	if e != nil {
		t.Fatal(e)
	}
	v := intrusionTargetDetachResult{1, g.ID, g.Attempt, hardeningJournalDigest(raw), d.ModuleSHA256, g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart, d.NetNS, "exact_original_target_action_detached_legacy_retained", 101, 102, 103, true, false, false, nil}
	b, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(b, &m)
	b, _ = json.Marshal(m)
	return append(b, '\n')
}

func TestIntrusionTargetDetachOriginalOnceAndLostReply(t *testing.T) {
	for _, kind := range []string{"confirmed", "empty", "missing"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionCleanupObservationFixture(t, false, kind)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			before := intrusionCleanupObservationFiles(t, s)
			run := s.Config.Run
			calls := 0
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
					calls++
					// The real RPC must acquire the original EX, so the caller must
					// release it before waiting. This fixture does not run Fail2ban.
					f, e := os.Open(filepath.Join(base, "dispatch.lock"))
					if e != nil {
						t.Fatal(e)
					}
					defer f.Close()
					if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
						t.Fatal("RPC deadlock", e)
					}
					defer unix.Flock(int(f.Fd()), unix.LOCK_UN)
					st.Actions.Actions = st.Actions.Actions[:1]
					st.Actions.Recipes = st.Actions.Recipes[:1]
					if e = os.WriteFile(filepath.Join(base, "target-detach.result.json"), intrusionDetachFixtureResult(t, base, g), 0600); e != nil {
						t.Fatal(e)
					}
					return "", errors.New("fixture lost response")
				}
				return run(ctx, name, args...)
			}
			o, e := s.detachIntrusionTarget(context.Background(), lock, g, raw)
			if e != nil {
				t.Fatal(e)
			}
			if o.State != "confirmed_current_detached" || o.ResultState != "confirmed" || o.Decision.HistoricalCleanupConfirmed != (kind == "confirmed") || o.Current.HistoricalCommitConfirmed != (kind == "confirmed") {
				t.Fatal("history/current contract", o.State)
			}
			o.Close()
			if _, e = s.detachIntrusionTarget(context.Background(), lock, g, raw); e == nil || calls != 1 {
				t.Fatal("mutation replay", e, calls)
			}
			for n := 0; n < 2; n++ {
				o, e = s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
				if e != nil {
					t.Fatal(e)
				}
				if o.State != "confirmed_current_detached" {
					t.Fatal(o.State)
				}
				o.Close()
			}
			for p, v := range before {
				if intrusionCleanupObservationFiles(t, s)[p] != v {
					t.Fatal("old evidence changed", p)
				}
			}
		})
	}
}

func TestIntrusionTargetDetachAbsentResultKeepsUnknown(t *testing.T) {
	for _, kind := range []string{"missing", "empty"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionCleanupObservationFixture(t, false, "empty")
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			run := s.Config.Run
			calls := 0
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
					calls++
					st.Actions.Actions = st.Actions.Actions[:1]
					st.Actions.Recipes = st.Actions.Recipes[:1]
					if kind == "empty" {
						if e := os.WriteFile(filepath.Join(base, "target-detach.result.json"), nil, 0600); e != nil {
							t.Fatal(e)
						}
					}
					return "", errors.New("fixture worker died after exchange")
				}
				return run(ctx, name, args...)
			}
			o, e := s.detachIntrusionTarget(context.Background(), lock, g, raw)
			o.Close()
			if e == nil {
				t.Fatal("missing commit reported success")
			}
			o, e = s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
			if e != nil {
				t.Fatal(e)
			}
			defer o.Close()
			if o.State != "current_detached_result_unknown" || o.Result != nil || o.Current.HistoricalCommitConfirmed || calls != 1 {
				t.Fatal("unknown rewritten", o.State)
			}
		})
	}
}

func TestIntrusionTargetDetachRefusesOrphanAndCurrentTarget(t *testing.T) {
	for _, kind := range []string{"intent", "result", "present", "legacy-only"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionCleanupObservationFixture(t, kind == "present", "missing")
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			if kind == "intent" || kind == "result" {
				leaf := "target-detach.intent.json"
				if kind == "result" {
					leaf = "target-detach.result.json"
				}
				if e := os.WriteFile(filepath.Join(base, leaf), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "legacy-only" {
				st.Actions.Actions = st.Actions.Actions[:1]
				st.Actions.Recipes = st.Actions.Recipes[:1]
			}
			before := intrusionCleanupObservationFiles(t, s)
			o, e := s.detachIntrusionTarget(context.Background(), lock, g, raw)
			o.Close()
			if e == nil {
				t.Fatal("unsafe detach admitted")
			}
			after := intrusionCleanupObservationFiles(t, s)
			a, _ := json.Marshal(before)
			b, _ := json.Marshal(after)
			if !bytes.Equal(a, b) {
				t.Fatal("refusal changed original evidence")
			}
		})
	}
}

func TestIntrusionTargetDetachDecisionAndResultRejectUnknown(t *testing.T) {
	s, lock, g, raw, _ := intrusionCleanupObservationFixture(t, false, "empty")
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			return "", errors.New("fixture before exchange")
		}
		return run(ctx, name, args...)
	}
	o, _ := s.detachIntrusionTarget(context.Background(), lock, g, raw)
	o.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	data, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := intrusionTargetDetachDecisionDecode(data, g)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"job", "module", "receipt-history", "basis", "time", "alias", "null-bool"} {
		t.Run(kind, func(t *testing.T) {
			v := d
			switch kind {
			case "job":
				v.ID = strings.Repeat("f", 32)
			case "module":
				v.ModuleSHA256 = ""
			case "receipt-history":
				v.HistoricalCleanupConfirmed = true
			case "basis":
				v.ContinuationBasis = "original_receipt_and_current_legacy_coverage"
			case "time":
				v.At = "unknown"
			}
			b, _ := intrusionBackendGuardEncode(v)
			if kind == "alias" {
				b = append(b, ' ')
			}
			if kind == "null-bool" {
				changed := bytes.Replace(b, []byte(`"historical_cleanup_confirmed": false`), []byte(`"historical_cleanup_confirmed": null`), 1)
				if bytes.Equal(changed, b) {
					t.Fatal("negative fixture did not replace the actual field")
				}
				b = changed
			}
			if _, e = intrusionTargetDetachDecisionDecode(b, g); e == nil {
				t.Fatal("bad decision accepted")
			}
		})
	}
	r := intrusionDetachFixtureResult(t, base, g)
	if _, e = intrusionTargetDetachResultDecode(r, d, hardeningJournalDigest(data), g); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"job", "decision", "native", "tickets", "mapping", "null-bool", "alias"} {
		t.Run(kind, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(r, &m)
			switch kind {
			case "job":
				m["id"] = strings.Repeat("f", 32)
			case "decision":
				m["decision_sha256"] = strings.Repeat("e", 64)
			case "native":
				m["native_called"] = true
			case "tickets":
				m["tickets_mutated"] = true
			case "mapping":
				m["after_mapping"] = m["before_mapping"]
			case "null-bool":
				m["native_called"] = nil
			}
			b, _ := json.Marshal(m)
			b = append(b, '\n')
			if kind == "alias" {
				b = append(b, ' ')
			}
			if _, e = intrusionTargetDetachResultDecode(b, d, hardeningJournalDigest(data), g); e == nil {
				t.Fatal("bad result accepted")
			}
		})
	}
}
