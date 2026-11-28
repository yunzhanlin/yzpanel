//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionDetachCurrentFixture(t *testing.T, history, result string, resumes int) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g, raw, st := intrusionDetachResumeFixture(t, history)
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	if resumes > 0 {
		intrusionDetachChainRecords(t, s, g, resumes)
	}
	st.Actions.Actions, st.Actions.Recipes = st.Actions.Actions[:1], st.Actions.Recipes[:1]
	switch result {
	case "missing":
	case "empty":
		if e := os.WriteFile(filepath.Join(base, "target-detach.result.json"), nil, 0600); e != nil {
			t.Fatal(e)
		}
	case "partial":
		if e := os.WriteFile(filepath.Join(base, "target-detach.result.json"), []byte("{\n\"format\":"), 0600); e != nil {
			t.Fatal(e)
		}
	default:
		t.Fatal("unknown result fixture")
	}
	return s, lock, g, raw, st
}

func TestIntrusionTargetDetachCurrentExplicit(t *testing.T) {
	for _, c := range []struct {
		history, result string
		resumes         int
	}{{"confirmed", "missing", 0}, {"empty", "empty", 0}, {"partial", "partial", 2}} {
		t.Run(c.history+"-"+c.result, func(t *testing.T) {
			s, lock, g, raw, _ := intrusionDetachCurrentFixture(t, c.history, c.result, c.resumes)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			before := intrusionCleanupObservationFiles(t, s)
			run := s.Config.Run
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/fail2ban-client" && strings.Contains(strings.Join(args, " "), "_panel_") {
					t.Fatal("current-only confirmation dispatched a mutation RPC", args)
				}
				return run(ctx, name, args...)
			}
			control := core.ID()
			o, e := s.confirmCurrentIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
			if e != nil {
				t.Fatal(e)
			}
			if o.State != "confirmed_current_detached_by_explicit_observation" || o.Result != nil || o.CurrentConfirmation == nil || o.CurrentConfirmation.HistoricalDetachConfirmed || o.CurrentConfirmation.HistoricalCleanupConfirmed != (c.history == "confirmed") || o.CurrentConfirmation.ResumeCount != c.resumes || o.CurrentConfirmation.OriginalResultState != map[bool]string{true: "missing", false: "partial_unknown"}[c.result == "missing"] {
				t.Fatal("current/historical separation", o.State, o.CurrentConfirmation)
			}
			o.Close()
			file := filepath.Join(base, intrusionDetachCurrentName)
			saved, _ := os.ReadFile(file)
			meta, _ := os.Stat(file)
			o, e = s.confirmCurrentIntrusionTargetDetachment(context.Background(), lock, g, raw, control)
			if e != nil {
				t.Fatal(e)
			}
			probe, e := os.Open(filepath.Join(base, "dispatch.lock"))
			if e != nil {
				t.Fatal(e)
			}
			if e = unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(e, unix.EWOULDBLOCK) {
				t.Fatal("returned original EX was released", e)
			}
			probe.Close()
			o.Close()
			o, e = s.confirmCurrentIntrusionTargetDetachment(context.Background(), lock, g, raw, core.ID())
			o.Close()
			if e == nil {
				t.Fatal("different control adopted existing confirmation")
			}
			after, _ := os.ReadFile(file)
			afterMeta, _ := os.Stat(file)
			if !bytes.Equal(saved, after) || !intrusionCleanupRecordSame(meta, afterMeta) {
				t.Fatal("current confirmation refreshed")
			}
			for p, value := range before {
				if intrusionCleanupObservationFiles(t, s)[p] != value {
					t.Fatal("original unknown or decision changed", p)
				}
			}
		})
	}
}

func TestIntrusionTargetDetachCurrentDecode(t *testing.T) {
	s, lock, g, raw, _ := intrusionDetachCurrentFixture(t, "empty", "empty", 2)
	o, e := s.confirmCurrentIntrusionTargetDetachment(context.Background(), lock, g, raw, core.ID())
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	b, e := os.ReadFile(filepath.Join(base, intrusionDetachCurrentName))
	if e != nil {
		t.Fatal(e)
	}
	for _, key := range []string{"id", "attempt", "control_id", "guard_sha256", "decision_sha256", "module_sha256", "original_result_state", "original_result_sha256", "resume_count", "resume_control_id", "resume_sha256", "historical_cleanup_confirmed", "historical_detach_confirmed", "current_phase_sha256", "netns", "pid", "start", "basis", "observed_at", "extra", "null", "noncanonical"} {
		t.Run(key, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(b, &m)
			target := key
			if key == "null" {
				target = "historical_detach_confirmed"
			}
			old, _ := json.Marshal(m[target])
			switch key {
			case "resume_count", "netns":
				m[key] = 999
			case "historical_cleanup_confirmed", "historical_detach_confirmed":
				m[key] = true
			case "null":
				m["historical_detach_confirmed"] = nil
			case "control_id":
				m[key] = o.Resume.ControlID
			case "current_phase_sha256":
				m[key] = "invalid"
			default:
				m[key] = "unknown"
			}
			value, _ := json.Marshal(m[target])
			data := bytes.Replace(b, []byte(`"`+target+`": `+string(old)), []byte(`"`+target+`": `+string(value)), 1)
			if key == "extra" {
				data = bytes.Replace(b, []byte("{\n"), []byte("{\n  \"extra\":true,\n"), 1)
			}
			if key == "noncanonical" {
				data = append(b, ' ')
			}
			if bytes.Equal(data, b) {
				t.Fatal("negative fixture did not change exact original field")
			}
			if _, e = intrusionDetachCurrentDecode(data, o, g); e == nil {
				t.Fatal("malformed current confirmation accepted")
			}
		})
	}
}

func TestIntrusionTargetDetachCurrentRefusal(t *testing.T) {
	for _, kind := range []string{"registered", "valid-result", "invalid-result", "orphan-alias", "empty-current", "partial-chain", "current-link"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionDetachCurrentFixture(t, "empty", "empty", 0)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			switch kind {
			case "registered":
				st.Actions.Actions, st.Actions.Recipes = st.Actions.Actions[:2], st.Actions.Recipes[:2]
			case "valid-result":
				os.WriteFile(filepath.Join(base, "target-detach.result.json"), intrusionDetachFixtureResult(t, base, g), 0600)
			case "invalid-result":
				os.WriteFile(filepath.Join(base, "target-detach.result.json"), []byte("{}\n"), 0600)
			case "orphan-alias":
				os.WriteFile(filepath.Join(base, "target-detach.current-02.json"), []byte("{}\n"), 0600)
			case "empty-current":
				os.WriteFile(filepath.Join(base, intrusionDetachCurrentName), nil, 0600)
			case "partial-chain":
				os.WriteFile(filepath.Join(base, "target-detach.resume.json"), []byte("{\n"), 0600)
			case "current-link":
				os.Symlink("target-detach.result.json", filepath.Join(base, intrusionDetachCurrentName))
			}
			before := intrusionCleanupObservationFiles(t, s)
			o, e := s.confirmCurrentIntrusionTargetDetachment(context.Background(), lock, g, raw, core.ID())
			o.Close()
			if e == nil {
				t.Fatal("unsafe current-only confirmation accepted")
			}
			a, _ := json.Marshal(before)
			b, _ := json.Marshal(intrusionCleanupObservationFiles(t, s))
			if !bytes.Equal(a, b) {
				t.Fatal("refusal rewrote original evidence")
			}
		})
	}
}

func TestIntrusionTargetDetachCurrentPublication(t *testing.T) {
	if point := os.Getenv("PANEL_TEST_CURRENT_PUBLISH_DEATH"); point != "" {
		root, e := os.OpenRoot(os.Getenv("PANEL_TEST_CURRENT_PUBLISH_DIRECTORY"))
		if e != nil {
			t.Fatal(e)
		}
		defer root.Close()
		e = intrusionDetachCurrentPublish(context.Background(), root, []byte("{\"complete\":true}\n"), func() error { return nil }, func(at string) error {
			if at == point {
				os.Stdout.WriteString("actual-original-writer-" + point + "\n")
				self, _ := os.FindProcess(os.Getpid())
				self.Kill()
				select {}
			}
			return nil
		})
		t.Fatal("expected original writer death", e)
	}
	for _, point := range []string{"before-link", "after-link"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			program, _ := os.Executable()
			cmd := exec.Command(program, "-test.run=^TestIntrusionTargetDetachCurrentPublication$", "-test.v", "-test.timeout=10s")
			cmd.Env = append(os.Environ(), "PANEL_TEST_CURRENT_PUBLISH_DEATH="+point, "PANEL_TEST_CURRENT_PUBLISH_DIRECTORY="+dir)
			output, e := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || !strings.Contains(string(output), "actual-original-writer-"+point) {
				t.Fatal("actual child boundary death not proved", e, string(output))
			}
			entries, _ := os.ReadDir(dir)
			if point == "before-link" {
				if len(entries) != 0 {
					t.Fatal("anonymous writer left named partial", entries)
				}
			} else {
				if len(entries) != 1 || entries[0].Name() != intrusionDetachCurrentName {
					t.Fatal("atomic writer left unknown names")
				}
				b, _ := os.ReadFile(filepath.Join(dir, intrusionDetachCurrentName))
				if string(b) != "{\"complete\":true}\n" {
					t.Fatal("post-link death left incomplete record")
				}
			}
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			e = intrusionDetachCurrentPublish(context.Background(), root, []byte("{\"new\":true}\n"), func() error { return nil }, nil)
			if (point == "before-link") != (e == nil) {
				t.Fatal("new publication vs no-overwrite", e)
			}
		})
	}
}
