//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func intrusionCleanupObservationFixture(t *testing.T, present bool, receipt string) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g, raw, st := intrusionTargetOriginFixture(t, true)
	module, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer module.Close()
	binding, e := s.readIntrusionTicketBinding(module, g, raw)
	if e != nil {
		t.Fatal(e)
	}
	origin, e := s.readIntrusionTargetOriginRecords(module, g, binding, nil)
	if e != nil {
		t.Fatal(e)
	}
	handoff, e := os.ReadFile(filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "ticket-handoff.json"))
	if e != nil {
		t.Fatal(e)
	}
	intent := intrusionTargetCleanupIntent{1, g.ID, g.Attempt, hardeningJournalDigest(raw), "delete-original-target-by-handle-and-generation", origin, hardeningJournalDigest(handoff), strings.Repeat("a", 64), intrusionTargetNetNS(), 7, time.Now().UTC().Format(time.RFC3339Nano)}
	iraw, e := intrusionBackendGuardEncode(intent)
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(module, "target-cleanup.intent.json", iraw); e != nil {
		t.Fatal(e)
	}
	switch receipt {
	case "confirmed":
		r := intrusionTargetCleanupReceipt{1, g.ID, g.Attempt, hardeningJournalDigest(iraw), "target_deleted_legacy_retained", 8, strings.Repeat("b", 64), time.Now().UTC().Format(time.RFC3339Nano)}
		encoded, _ := intrusionBackendGuardEncode(r)
		e = intrusionBackendExclusiveWrite(module, "target-cleanup.receipt.json", encoded)
	case "empty":
		e = intrusionBackendExclusiveWrite(module, "target-cleanup.receipt.json", nil)
	case "partial":
		e = intrusionBackendExclusiveWrite(module, "target-cleanup.receipt.json", []byte("{\n  \"format\":"))
	case "missing":
	default:
		t.Fatal("unknown fixture")
	}
	if e != nil {
		t.Fatal(e)
	}
	if !present {
		p, _ := intrusionBackendPlanDecode(g.Preparation, g.ID)
		st.Ruleset, _, _, e = intrusionBackendSplitNft(st.Ruleset, p.TargetPolicy.Table, false)
		if e != nil {
			t.Fatal(e)
		}
		st.Directory, _, _, e = intrusionBackendSplitNft(st.Directory, p.TargetPolicy.Table, true)
		if e != nil {
			t.Fatal(e)
		}
	}
	return s, lock, g, raw, st
}
func intrusionCleanupObservationFiles(t *testing.T, s *Service) map[string]string {
	t.Helper()
	out := map[string]string{}
	e := filepath.Walk(s.Config.SecurityDir, func(p string, i os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if i.Mode().IsRegular() {
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			out[p] = hardeningJournalDigest(b) + ":" + i.ModTime().String()
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func TestIntrusionTargetCleanupObservationSeparatesHistoryAndCurrentState(t *testing.T) {
	for _, kind := range []string{"confirmed-absent", "missing-absent", "empty-absent", "partial-absent", "missing-present", "confirmed-present"} {
		t.Run(kind, func(t *testing.T) {
			receipt := strings.Split(kind, "-")[0]
			present := strings.HasSuffix(kind, "present")
			s, lock, g, raw, _ := intrusionCleanupObservationFixture(t, present, receipt)
			before := intrusionCleanupObservationFiles(t, s)
			o, e := s.observeIntrusionTargetCleanup(context.Background(), lock, g, raw)
			if e != nil {
				t.Fatal(e)
			}
			defer o.Close()
			if o.ContinueWithoutDelete == present || o.HistoricalCommitConfirmed != (receipt == "confirmed") || o.Current.Kernel.TargetPresent != present {
				t.Fatal(o.State, o.ReceiptState)
			}
			if !present && receipt != "confirmed" && (o.State != "unconfirmed_current_target_absent" || o.ContinuationBasis != "current_absence_and_legacy_coverage_not_commit_history") {
				t.Fatal("unknown changed into historical success", o)
			}
			if present && receipt == "confirmed" && o.State != "receipt_conflicts_current_target_present" {
				t.Fatal("receipt hid current conflict")
			}
			leasePath := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "dispatch.lock")
			probe, e := os.Open(leasePath)
			if e != nil {
				t.Fatal(e)
			}
			if unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB) == nil {
				t.Fatal("original EX not retained")
			}
			probe.Close()
			o.Close()
			after := intrusionCleanupObservationFiles(t, s)
			a, _ := json.Marshal(before)
			b, _ := json.Marshal(after)
			if !bytes.Equal(a, b) {
				t.Fatal("observer wrote original evidence")
			}
		})
	}
}
func TestIntrusionTargetCleanupObservationRejectsChangedOriginalRecords(t *testing.T) {
	for _, kind := range []string{"intent-missing", "intent-partial", "intent-alias", "intent-job", "intent-netns", "intent-generation", "intent-origin", "intent-handoff", "intent-before-start", "receipt-job", "receipt-generation", "receipt-phase", "receipt-format", "receipt-state", "receipt-valid-foreign", "receipt-symlink"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, _ := intrusionCleanupObservationFixture(t, false, "confirmed")
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			edit := func(leaf string, change func(map[string]any)) {
				t.Helper()
				p := filepath.Join(base, leaf)
				b, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				var v map[string]any
				json.Unmarshal(b, &v)
				change(v)
				b, _ = json.Marshal(v)
				if leaf == "target-cleanup.intent.json" && kind != "intent-alias" {
					var typed intrusionTargetCleanupIntent
					json.Unmarshal(b, &typed)
					b, e = intrusionBackendGuardEncode(typed)
				} else if leaf == "target-cleanup.receipt.json" {
					var typed intrusionTargetCleanupReceipt
					json.Unmarshal(b, &typed)
					b, e = intrusionBackendGuardEncode(typed)
				} else {
					b = append(b, '\n')
				}
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
				if leaf == "target-cleanup.intent.json" && kind != "intent-alias" {
					rpath := filepath.Join(base, "target-cleanup.receipt.json")
					rbytes, e := os.ReadFile(rpath)
					if e != nil {
						t.Fatal(e)
					}
					var r intrusionTargetCleanupReceipt
					json.Unmarshal(rbytes, &r)
					r.IntentSHA256 = hardeningJournalDigest(b)
					rbytes, e = intrusionBackendGuardEncode(r)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(rpath, rbytes, 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			switch kind {
			case "intent-missing":
				os.Remove(filepath.Join(base, "target-cleanup.intent.json"))
			case "intent-partial":
				os.WriteFile(filepath.Join(base, "target-cleanup.intent.json"), []byte("{"), 0600)
			case "intent-alias":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["Operation"] = v["operation"]; delete(v, "operation") })
			case "intent-job":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["id"] = g.Attempt })
			case "intent-netns":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["netns"] = 1 })
			case "intent-generation":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["generation"] = 0 })
			case "intent-origin":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["origin"].(map[string]any)["TableHandle"] = 2 })
			case "intent-handoff":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["handoff_sha256"] = strings.Repeat("0", 64) })
			case "intent-before-start":
				edit("target-cleanup.intent.json", func(v map[string]any) { v["at"] = "2000-01-01T00:00:00Z" })
			case "receipt-job":
				edit("target-cleanup.receipt.json", func(v map[string]any) { v["id"] = g.Attempt })
			case "receipt-generation":
				edit("target-cleanup.receipt.json", func(v map[string]any) { v["generation"] = 20 })
			case "receipt-phase":
				edit("target-cleanup.receipt.json", func(v map[string]any) { v["current_phase_sha256"] = "unknown" })
			case "receipt-format":
				edit("target-cleanup.receipt.json", func(v map[string]any) { v["format"] = 2 })
			case "receipt-state":
				edit("target-cleanup.receipt.json", func(v map[string]any) { v["state"] = "rolled_back" })
			case "receipt-valid-foreign":
				os.WriteFile(filepath.Join(base, "target-cleanup.receipt.json"), []byte("{\"foreign\":true}"), 0600)
			case "receipt-symlink":
				os.Remove(filepath.Join(base, "target-cleanup.receipt.json"))
				os.Symlink("target-ready.json", filepath.Join(base, "target-cleanup.receipt.json"))
			}
			if o, e := s.observeIntrusionTargetCleanup(context.Background(), lock, g, raw); e == nil {
				o.Close()
				t.Fatal("changed original accepted", kind)
			}
		})
	}
}

func TestIntrusionTargetCleanupObservationNanoTimeContract(t *testing.T) {
	for _, v := range []string{"2026-11-05T12:40:31.853774947Z", "2026-11-05T12:40:31Z", "2026-11-05T12:40:31.12Z"} {
		if !intrusionCleanupCanonicalTime(v) {
			t.Fatal("producer timestamp rejected", v)
		}
	}
	for _, v := range []string{"2026-11-05T12:40:31.1200Z", "2026-11-05T12:40:31.0Z", "2026-11-05T12:40:31+00:00", "unknown"} {
		if intrusionCleanupCanonicalTime(v) {
			t.Fatal("noncanonical time", v)
		}
	}
}
func TestIntrusionTargetCleanupObservationRejectsSameByteReplacement(t *testing.T) {
	s, lock, g, raw, _ := intrusionCleanupObservationFixture(t, false, "confirmed")
	p := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "target-cleanup.receipt.json")
	data, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	inspect := s.Config.Inspect
	replaced := false
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		if !replaced {
			replaced = true
			if e := os.WriteFile(p+".replacement", data, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(p+".replacement", p); e != nil {
				t.Fatal(e)
			}
		}
		return inspect(ctx, name, args...)
	}
	if o, e := s.observeIntrusionTargetCleanup(context.Background(), lock, g, raw); e == nil {
		o.Close()
		t.Fatal("same bytes new inode accepted")
	}
	if !replaced {
		t.Fatal("concurrent replacement fixture never reached inspection")
	}
}

func TestIntrusionTargetCleanupObservationEmptyReceiptRequiresExactPrivateFile(t *testing.T) {
	for _, kind := range []string{"empty", "mode", "hardlink", "symlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			root, e := os.OpenRoot(base)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			p := filepath.Join(base, "target-cleanup.receipt.json")
			switch kind {
			case "symlink":
				os.WriteFile(filepath.Join(base, "other"), nil, 0600)
				os.Symlink("other", p)
			case "directory":
				os.Mkdir(p, 0700)
			case "fifo":
				if e := unix.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			default:
				if e := os.WriteFile(p, nil, 0600); e != nil {
					t.Fatal(e)
				}
				if kind == "mode" {
					os.Chmod(p, 0644)
				}
				if kind == "hardlink" {
					if e := os.Link(p, p+".link"); e != nil {
						t.Fatal(e)
					}
				}
			}
			got, e := intrusionCleanupReadReceipt(root, p)
			if kind == "empty" {
				if e != nil || !got.existed || got.mode != 0600 || len(got.data) != 0 {
					t.Fatal("exact empty receipt not observable", e)
				}
			} else if e == nil {
				t.Fatal("unsafe empty receipt accepted", kind)
			}
		})
	}
}
