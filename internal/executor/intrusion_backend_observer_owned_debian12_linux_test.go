//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const intrusionM491QA = "/var/lib/panel-m399-qa/m491-native-observer-v1"

type intrusionM491Input struct{ Case, SystemRoot, SecurityDir, ID, Attempt, ProgramSHA256 string }

func intrusionM491Machine() error {
	host, err := os.Hostname()
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || e != nil || host != "lima-panel-cleanup-m399-debian12" || string(boot) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02\n" || os.Geteuid() != 0 {
		return fmt.Errorf("private M491 machine/boot not bound")
	}
	return nil
}

// Test-only fixed CLI adapter. The resident executable does not contain this
// path selection or fixture root. It runs the SAME lower observer and actual
// systemd/cgroup/program/budget verifier, never a mocked unit response.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == intrusionBackendObserverFlag {
		if path, err := os.Executable(); err == nil && path == intrusionM547QA+"/executor.test" {
			os.Exit(intrusionM534Observer())
		}
		if path, err := os.Executable(); err == nil && (path == intrusionM534QA+"/executor.test" || path == intrusionM534RetryQA+"/executor.test" || path == intrusionM534ThirdQA+"/executor.test" || path == intrusionM534FourthQA+"/executor.test" || path == intrusionM538QA+"/executor.test" || path == intrusionM544QA+"/executor.test") {
			os.Exit(intrusionM534Observer())
		}
		if path, err := os.Executable(); err == nil && (path == intrusionM533QA+"/executor.test" || path == intrusionM533RetryQA+"/executor.test") {
			os.Exit(intrusionM533Observer())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM532RetryQA+"/executor.test" {
			os.Exit(intrusionM532RetryObserver())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM532QA+"/executor.test" {
			os.Exit(intrusionM532Observer())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM531QA+"/executor.test" {
			os.Exit(intrusionM531Observer())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM530RetryQA+"/executor.test" {
			os.Exit(intrusionM530RetryObserver())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM530QA+"/executor.test" {
			os.Exit(intrusionM530Observer())
		}
		if path, err := os.Executable(); err == nil && path == intrusionM529QA+"/executor.test" {
			os.Exit(intrusionM529Observer())
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM523QA, "executor.test") {
			os.Exit(intrusionM523Observer())
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM522QA, "executor.test") {
			os.Exit(intrusionM522Observer())
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM512QA, "executor.test") {
			os.Exit(intrusionM512Observer())
		}
		if path, err := os.Executable(); err == nil && (path == filepath.Join(intrusionM507QA, "executor.test") || path == filepath.Join(intrusionM507RetryQA, "executor.test") || path == filepath.Join(intrusionM508DiagnosticQA, "executor.test") || path == filepath.Join(intrusionM510QA, "executor.test") || path == filepath.Join(intrusionM510RetryQA, "executor.test")) {
			os.Exit(intrusionOwnedBackendObserver(filepath.Dir(path)))
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM506RetryQA, "executor.test") {
			os.Exit(intrusionOwnedBackendObserver(intrusionM506RetryQA))
		}
		if path, err := os.Executable(); err == nil && (path == filepath.Join(intrusionM501ConfirmedQA, "executor.test") || path == filepath.Join(intrusionM501PartialQA, "executor.test") || path == filepath.Join(intrusionM502QA, "executor.test") || path == filepath.Join(intrusionM503QA, "executor.test") || path == filepath.Join(intrusionM504QA, "executor.test") || path == filepath.Join(intrusionM505QA, "executor.test") || path == filepath.Join(intrusionM506QA, "executor.test")) {
			base := filepath.Dir(path)
			os.Exit(intrusionOwnedBackendObserver(base))
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM500QA, "executor.test") {
			os.Exit(intrusionOwnedBackendObserver(intrusionM500QA))
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM499QA, "executor.test") {
			os.Exit(intrusionOwnedBackendObserver(intrusionM499QA))
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM498QA, "executor.test") {
			os.Exit(intrusionOwnedBackendObserver(intrusionM498QA))
		}
		if path, err := os.Executable(); err == nil && path == filepath.Join(intrusionM497QA, "executor.test") {
			os.Exit(intrusionM497Observer())
		}
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "private observer arguments")
			os.Exit(1)
		}
		if err := intrusionM491Machine(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		id, attempt, err := intrusionBackendRecoveryKeyParts(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		programPath, err := os.Executable()
		if err != nil || programPath != filepath.Join(intrusionM491QA, "executor.test") {
			fmt.Fprintln(os.Stderr, "private program path")
			os.Exit(1)
		}
		program, err := intrusionBackendProgramRead(programPath, false)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var in intrusionM491Input
		found := false
		for _, kind := range []string{"before", "after"} {
			raw, e := os.ReadFile(filepath.Join(intrusionM491QA, kind+"-input.json"))
			if os.IsNotExist(e) {
				continue
			}
			var v intrusionM491Input
			if e != nil || len(raw) > 16<<10 || json.Unmarshal(raw, &v) != nil {
				fmt.Fprintln(os.Stderr, "private original input invalid")
				os.Exit(1)
			}
			if v.ID == id && v.Attempt == attempt {
				if found || v.Case != kind || !strings.HasPrefix(v.SystemRoot, intrusionM491QA+"/trusted-tmp/") || v.SecurityDir != filepath.Join(v.SystemRoot, "security") || v.ProgramSHA256 != program.SHA256 {
					fmt.Fprintln(os.Stderr, "private original scope invalid")
					os.Exit(1)
				}
				in = v
				found = true
			}
		}
		if !found {
			fmt.Fprintln(os.Stderr, "private original not found")
			os.Exit(1)
		}
		s := New(Config{SystemRoot: in.SystemRoot, SecurityDir: in.SecurityDir})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r, err := s.observeIntrusionBackendAt(ctx, id, attempt, program, s.requireIntrusionBackendObserverUnit)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if r.State != "not_published" {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestOwnedM491Debian12ObserverProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M491") != "debian12-private-independent-observer" {
		t.Skip("explicit private original producer only")
	}
	if err := intrusionM491Machine(); err != nil {
		t.Fatal(err)
	}
	kind := os.Getenv("PANEL_OWNED_M491_CASE")
	if kind != "before" && kind != "after" {
		t.Fatal("private original case")
	}
	programPath, err := os.Executable()
	if err != nil || programPath != filepath.Join(intrusionM491QA, "executor.test") {
		t.Fatal("private program path", err)
	}
	s, lock, g := intrusionBackendGuardFixture(t)
	defer lock.Close()
	s.Config.Run = RunCommand
	s.Config.Inspect = RunInspectionCommand
	program, err := intrusionBackendProgramRead(programPath, false)
	if err != nil {
		t.Fatal(err)
	}
	in := intrusionM491Input{Case: kind, SystemRoot: s.Config.SystemRoot, SecurityDir: s.Config.SecurityDir, ID: g.ID, Attempt: g.Attempt, ProgramSHA256: program.SHA256}
	raw, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	q, err := os.OpenRoot(intrusionM491QA)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err = intrusionBackendExclusiveWrite(q, kind+"-input.json", append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	arm, err := s.armIntrusionBackendObserver(ctx, lock, g, program)
	if err != nil {
		t.Fatal("actual independent arm", err)
	}
	if kind == "after" {
		if _, err = s.intrusionBackendGuardStore(lock, g); err != nil {
			t.Fatal("actual private guard publish", err)
		}
	}
	data, err := json.MarshalIndent(map[string]any{"case": kind, "unit": intrusionBackendObserverUnit(g.ID, g.Attempt), "arm_guard_SHA256": arm.GuardSHA256, "ID": g.ID, "attempt": g.Attempt, "armed_actual_timer": true, "guard_published": kind == "after", "fixture_only": true}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendExclusiveWrite(q, kind+"-cut-ready.json", append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	// The external bound QA controller SIGKILLs this exact producer. No public
	// helper or request can select a fault, root, unit or command.
	select {}
}
