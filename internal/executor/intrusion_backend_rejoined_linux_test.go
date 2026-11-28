//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestIntrusionBackendRejoinedProcessIdentity(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "10")
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pid := strconv.Itoa(cmd.Process.Pid)
	b, e := os.ReadFile("/proc/" + pid + "/stat")
	if e != nil {
		t.Fatal(e)
	}
	p, e := parseProcStat(cmd.Process.Pid, string(b), uint64(os.Getpagesize()))
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/"})
	if _, e = s.intrusionOriginalProcessGone(pid, strconv.FormatUint(p.StartTime, 10)); e == nil {
		t.Fatal("live original accepted as gone")
	}
	state, e := s.intrusionOriginalProcessGone(pid, strconv.FormatUint(p.StartTime+1, 10))
	if e != nil || state != "pid_reused_not_original" {
		t.Fatal("numeric PID treated as the old lifetime", state, e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	cmd.Wait()
	state, e = s.intrusionOriginalProcessGone(pid, strconv.FormatUint(p.StartTime, 10))
	if e != nil || state != "not_present" {
		t.Fatal("actual reaped original death", state, e)
	}
	for _, bad := range []string{"0", "01", "../1", "999999999999999999999"} {
		if _, e = s.intrusionOriginalProcessGone(bad, "1"); e == nil {
			t.Fatal("unbounded process identity", bad)
		}
	}
}

func TestIntrusionBackendRejoinedStaticScope(t *testing.T) {
	_, original := intrusionBackendFixture(t)
	current := original.Observation
	current.Legacy.PID = "9876"
	current.Legacy.ProcessStart = "9876543"
	current.Timing.PID, current.Timing.ProcessStart = "9876", "9876543"
	if !intrusionRejoinedStaticEqual(original.Observation, current) {
		t.Fatal("explicit different lifetime rejected by pure static comparator")
	}
	for _, kind := range []string{"version", "journal", "ports", "limits", "factory", "recipe"} {
		t.Run(kind, func(t *testing.T) {
			changed := current
			switch kind {
			case "version":
				changed.Legacy.Version = "unknown"
			case "journal":
				changed.JournalMatch += " + _COMM=extra"
			case "ports":
				changed.SSHPorts = []int{22}
			case "limits":
				changed.Settings = map[string]int{"maxretry": 9}
			case "factory":
				changed.FactoryFile.Data = []byte("[sshd]\n")
			case "recipe":
				changed.Legacy.Recipe.Values = map[string]string{"actionban": "unknown"}
			}
			if intrusionRejoinedStaticEqual(original.Observation, changed) {
				t.Fatal("new lifetime widened the static scope")
			}
		})
	}
}

func TestIntrusionBackendRejoinedHistoryPreservesUnknown(t *testing.T) {
	for _, kind := range []string{"missing", "empty", "confirmed", "wrong-module"} {
		t.Run(kind, func(t *testing.T) {
			s, _, g, raw, _ := intrusionDetachCurrentFixture(t, "empty", "empty", 0)
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
			if kind == "missing" {
				os.Remove(filepath.Join(base, "target-detach.result.json"))
			}
			if kind == "confirmed" {
				os.WriteFile(filepath.Join(base, "target-detach.result.json"), intrusionDetachFixtureResult(t, base, g), 0600)
			}
			if kind == "wrong-module" {
				b, _ := os.ReadFile(filepath.Join(base, "target-detach.intent.json"))
				d, e := intrusionTargetDetachDecisionDecode(b, g)
				if e != nil {
					t.Fatal(e)
				}
				d.ModuleSHA256 = strings.Repeat("f", 64)
				b, _ = intrusionBackendGuardEncode(d)
				os.WriteFile(filepath.Join(base, "target-detach.intent.json"), b, 0600)
			}
			before := intrusionCleanupObservationFiles(t, s)
			root, e := os.OpenRoot(base)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("history read dispatched command")
				return "", errors.New("forbidden")
			}
			o, e := s.readIntrusionRejoinHistory(root, g, raw)
			if (kind == "wrong-module") != (e != nil) {
				t.Fatal("history binding", e)
			}
			if e == nil && (o.State != "original_history_only_not_new_service_commit" || o.Decision.HistoricalCleanupConfirmed || (kind == "confirmed") != (o.Result != nil)) {
				t.Fatal("unknown rewritten", o.State)
			}
			for name, saved := range before {
				if intrusionCleanupObservationFiles(t, s)[name] != saved {
					t.Fatal("history read changed old evidence", name)
				}
			}
		})
	}
}

func TestIntrusionBackendRejoinedDoesNotRelaxOriginalGuard(t *testing.T) {
	s, lock, g, raw, _ := intrusionDetachCurrentFixture(t, "confirmed", "empty", 0)
	before := intrusionCleanupObservationFiles(t, s)
	_, e := s.observeIntrusionBackendRejoined(context.Background(), nil, g, raw)
	if e == nil {
		t.Fatal("missing original lock accepted")
	}
	_, e = s.observeIntrusionBackendRejoined(context.Background(), lock, g, append(bytes.Clone(raw), ' '))
	if e == nil {
		t.Fatal("changed original guard accepted")
	}
	for name, saved := range before {
		if intrusionCleanupObservationFiles(t, s)[name] != saved {
			t.Fatal("rejected request changed pending history", name)
		}
	}
}
