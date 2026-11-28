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

func intrusionDetachResumeFixture(t *testing.T, kind string) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g, raw, st := intrusionCleanupObservationFixture(t, false, kind)
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
			return "", errors.New("fixture original RPC not executed")
		}
		return run(ctx, name, args...)
	}
	o, e := s.detachIntrusionTarget(context.Background(), lock, g, raw)
	o.Close()
	if e == nil || o.State != "current_registered_result_unknown" {
		t.Fatal("original unresolved fixture", e, o.State)
	}
	s.Config.Run = run
	return s, lock, g, raw, st
}
func intrusionDetachResumeFixtureResult(t *testing.T, base string, g intrusionBackendGuard) []byte {
	t.Helper()
	decision, e := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := intrusionTargetDetachDecisionDecode(decision, g)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(base, "target-detach.resume.json"))
	if e != nil {
		t.Fatal(e)
	}
	v, e := intrusionTargetDetachResumeDecode(raw, d, hardeningJournalDigest(decision))
	if e != nil {
		t.Fatal(e)
	}
	var m map[string]any
	if json.Unmarshal(intrusionDetachFixtureResult(t, base, g), &m) != nil {
		t.Fatal("result fixture")
	}
	m["format"] = 2
	m["resume"] = map[string]any{"control_id": v.ControlID, "intent_sha256": hardeningJournalDigest(raw)}
	b, _ := json.Marshal(m)
	return append(b, '\n')
}

func TestIntrusionTargetDetachResumeExplicitOncePreservesOriginal(t *testing.T) {
	for _, kind := range []string{"confirmed", "empty", "missing"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionDetachResumeFixture(t, kind)
			before := intrusionCleanupObservationFiles(t, s)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			run := s.Config.Run
			calls := 0
			control := strings.Repeat("e", 32)
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_resume_detach" {
					calls++
					f, e := os.Open(filepath.Join(base, "dispatch.lock"))
					if e != nil {
						t.Fatal(e)
					}
					defer f.Close()
					if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
						t.Fatal("resume RPC still held EX", e)
					}
					defer unix.Flock(int(f.Fd()), unix.LOCK_UN)
					st.Actions.Actions = st.Actions.Actions[:1]
					st.Actions.Recipes = st.Actions.Recipes[:1]
					if e = os.WriteFile(filepath.Join(base, "target-detach.result.json"), intrusionDetachResumeFixtureResult(t, base, g), 0600); e != nil {
						t.Fatal(e)
					}
					return "", errors.New("fixture lost explicit reply")
				}
				return run(ctx, name, args...)
			}
			o, e := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
			if e != nil {
				t.Fatal(e)
			}
			if o.State != "confirmed_current_detached" || o.Resume == nil || o.Resume.ControlID != control || o.Result == nil || o.Result.Format != 2 || o.Result.Resume == nil || o.Result.Resume.ControlID != control || o.Current.HistoricalCommitConfirmed != (kind == "confirmed") {
				t.Fatal("explicit resume contract", o.State)
			}
			o.Close()
			for _, next := range []string{control, strings.Repeat("f", 32)} {
				o, e = s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, next)
				o.Close()
				if e == nil || calls != 1 {
					t.Fatal("explicit control replayed", e, calls)
				}
			}
			o, e = s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
			if e != nil {
				t.Fatal(e)
			}
			if o.State != "confirmed_current_detached" || o.Resume.ControlID != control {
				t.Fatal(o.State)
			}
			o.Close()
			after := intrusionCleanupObservationFiles(t, s)
			for p, v := range before {
				if after[p] != v {
					t.Fatal("original history changed", p)
				}
			}
		})
	}
}

func TestIntrusionTargetDetachResumeRefusesAmbiguity(t *testing.T) {
	for _, kind := range []string{"partial-result", "already-detached", "target-present", "bad-control", "job-control", "orphan-resume"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionDetachResumeFixture(t, "empty")
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			control := strings.Repeat("e", 32)
			switch kind {
			case "partial-result":
				if e := os.WriteFile(filepath.Join(base, "target-detach.result.json"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "already-detached":
				st.Actions.Actions = st.Actions.Actions[:1]
				st.Actions.Recipes = st.Actions.Recipes[:1]
			case "target-present":
				st.Ruleset = bytes.Clone(g.Kernel.NftRuleset)
				st.Directory = bytes.Clone(g.Kernel.NftTables)
			case "bad-control":
				control = "arbitrary"
			case "job-control":
				control = g.ID
			case "orphan-resume":
				if e := os.WriteFile(filepath.Join(base, "target-detach.resume.json"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			// A target image is not part of g's pre-stage snapshot. Use the original
			// stored ready fixture rather than pretending the old empty image is it.
			if kind == "target-present" {
				_, _, _, _, present := intrusionCleanupObservationFixture(t, true, "empty")
				st.Ruleset = present.Ruleset
				st.Directory = present.Directory
			}
			before := intrusionCleanupObservationFiles(t, s)
			o, e := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
			o.Close()
			if e == nil {
				t.Fatal("ambiguous resume admitted")
			}
			a, _ := json.Marshal(before)
			b, _ := json.Marshal(intrusionCleanupObservationFiles(t, s))
			if !bytes.Equal(a, b) {
				t.Fatal("refusal changed records")
			}
		})
	}
}

func TestIntrusionTargetDetachResumeBareSuccessIsUnknown(t *testing.T) {
	t.Run("original-bare-success", func(t *testing.T) {
		s, lock, g, raw, _ := intrusionCleanupObservationFixture(t, false, "empty")
		run := s.Config.Run
		calls := 0
		s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_detach" {
				calls++
				return "Success\n", nil
			}
			return run(ctx, name, args...)
		}
		o, e := s.detachIntrusionTarget(context.Background(), lock, g, raw)
		o.Close()
		if e == nil || o.State != "current_registered_result_unknown" || o.Result != nil || calls != 1 {
			t.Fatal("original bare reply promoted", e, o.State)
		}
	})
	s, lock, g, raw, _ := intrusionDetachResumeFixture(t, "empty")
	run := s.Config.Run
	calls := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_resume_detach" {
			calls++
			return "Success\n", nil
		}
		return run(ctx, name, args...)
	}
	o, e := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, strings.Repeat("e", 32))
	o.Close()
	if e == nil || o.State != "current_registered_result_unknown" || o.Result != nil || calls != 1 {
		t.Fatal("bare success promoted", e, o.State)
	}
	o, e = s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, strings.Repeat("e", 32))
	o.Close()
	if e == nil || calls != 1 {
		t.Fatal("bare success replayed")
	}
}

func TestIntrusionTargetDetachResumeBindingAndResult(t *testing.T) {
	s, lock, g, raw, _ := intrusionDetachResumeFixture(t, "empty")
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_resume_detach" {
			return "", errors.New("fixture before resume exchange")
		}
		return run(ctx, name, args...)
	}
	o, _ := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, strings.Repeat("e", 32))
	o.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	decision, _ := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
	d, e := intrusionTargetDetachDecisionDecode(decision, g)
	if e != nil {
		t.Fatal(e)
	}
	resume, _ := os.ReadFile(filepath.Join(base, "target-detach.resume.json"))
	v, e := intrusionTargetDetachResumeDecode(resume, d, hardeningJournalDigest(decision))
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"job", "attempt", "control", "control-job", "decision", "phase", "netns", "time", "before-decision", "extra", "alias"} {
		t.Run(kind, func(t *testing.T) {
			next := v
			switch kind {
			case "job":
				next.ID = strings.Repeat("f", 32)
			case "attempt":
				next.Attempt = strings.Repeat("f", 32)
			case "control":
				next.ControlID = "unknown"
			case "control-job":
				next.ControlID = g.ID
			case "decision":
				next.DecisionSHA256 = strings.Repeat("f", 64)
			case "phase":
				next.CurrentPhaseSHA256 = "unknown"
			case "netns":
				next.NetNS++
			case "time":
				next.At = "2026-13-99T00:00:00Z"
			case "before-decision":
				next.At = g.StartedAt
			}
			encoded, _ := intrusionBackendGuardEncode(next)
			if kind == "alias" {
				encoded = append(encoded, ' ')
			}
			if kind == "extra" {
				var m map[string]any
				json.Unmarshal(encoded, &m)
				m["extra"] = true
				encoded, _ = json.Marshal(m)
			}
			if _, e = intrusionTargetDetachResumeDecode(encoded, d, hardeningJournalDigest(decision)); e == nil {
				t.Fatal("unbound resume accepted")
			}
		})
	}
	evidence := &intrusionTargetDetachResumeEvidence{v, hardeningJournalDigest(resume)}
	result := intrusionDetachResumeFixtureResult(t, base, g)
	if _, e = intrusionTargetDetachResultDecodeWithResume(result, d, hardeningJournalDigest(decision), g, evidence); e != nil {
		t.Fatal(e)
	}
	if _, e = intrusionTargetDetachResultDecode(result, d, hardeningJournalDigest(decision), g); e == nil {
		t.Fatal("resume result accepted as original")
	}
	if _, e = intrusionTargetDetachResultDecodeWithResume(intrusionDetachFixtureResult(t, base, g), d, hardeningJournalDigest(decision), g, evidence); e == nil {
		t.Fatal("original result accepted through resume fence")
	}
	for _, kind := range []string{"control", "sha", "extra", "null", "format"} {
		t.Run(kind, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(result, &m)
			r := m["resume"].(map[string]any)
			switch kind {
			case "control":
				r["control_id"] = g.ID
			case "sha":
				r["intent_sha256"] = strings.Repeat("f", 64)
			case "extra":
				r["extra"] = true
			case "null":
				m["resume"] = nil
			case "format":
				m["format"] = 1
			}
			encoded, _ := json.Marshal(m)
			encoded = append(encoded, '\n')
			if _, e = intrusionTargetDetachResultDecodeWithResume(encoded, d, hardeningJournalDigest(decision), g, evidence); e == nil {
				t.Fatal("unbound resume result accepted")
			}
		})
	}
}

func TestIntrusionTargetDetachResumeObservationRejectsReplacement(t *testing.T) {
	s, lock, g, raw, st := intrusionDetachResumeFixture(t, "empty")
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && strings.Join(args, " ") == "set sshd action nftables _panel_resume_detach" {
			return "", errors.New("fixture before exchange")
		}
		return run(ctx, name, args...)
	}
	o, _ := s.resumeIntrusionTargetDetachment(context.Background(), lock, g, raw, strings.Repeat("e", 32))
	o.Close()
	p := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "target-detach.resume.json")
	before, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	changed := false
	st.BeforeActions = func(_ int) {
		if !changed {
			changed = true
			if e = os.WriteFile(p+".replacement", before, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(p+".replacement", p); e != nil {
				t.Fatal(e)
			}
		}
	}
	o, e = s.observeIntrusionTargetDetachment(context.Background(), lock, g, raw)
	o.Close()
	if e == nil || !changed {
		t.Fatal("same-byte resume inode replacement accepted")
	}
}
