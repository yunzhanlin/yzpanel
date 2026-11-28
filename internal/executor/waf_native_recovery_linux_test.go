//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func nativeRecoveryFixture(t *testing.T) (string, string, string, string, wafNativeBackupManifest, wafNativeRecoveryTarget) {
	t.Helper()
	m, _ := nativeBackupFixture(t)
	base := t.TempDir()
	manifest, files := restoreFixture(t)
	controlData := restoreFixtureCipher(t, manifest, files, "", nil, false)
	control, pass, component := filepath.Join(base, "control.pbackup"), filepath.Join(base, "passphrase"), filepath.Join(base, "engine.pwaf")
	m.ControlSHA256 = wafNativeBackupDigest(controlData)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := encryptSystemBundle(raw, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{control: controlData, pass: []byte(restoreTestPass), component: cipher} {
		if err = os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	engines, records, work := filepath.Join(base, "engines"), filepath.Join(base, "records"), filepath.Join(base, "work")
	for name, mode := range map[string]os.FileMode{engines: 0755, records: 0700, work: 0700} {
		if err = os.Mkdir(name, mode); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	target := wafNativeRecoveryTarget{engines: engines, records: records,
		check: func(context.Context, wafEngineBuildRecord) error { return nil },
		probe: func(context.Context, string, string) error { return nil }}
	return component, control, pass, work, m, target
}

func TestWAFNativeRecoveryResumesPublicationAndPreservesIdentity(t *testing.T) {
	for _, cut := range []string{"publishing-engine", "engine-renamed", "publishing-record", "record-published"} {
		t.Run(cut, func(t *testing.T) {
			component, control, pass, work, m, target := nativeRecoveryFixture(t)
			reached := false
			target.step = func(phase string) error {
				if phase == cut {
					reached = true
					return errors.New("owned interruption")
				}
				return nil
			}
			if _, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target); err == nil || !reached {
				t.Fatal("publication checkpoint was not retained", err)
			}
			target.step = nil
			report, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target)
			if err != nil || !report.EngineInstalled || report.SiteProtectionApplied || report.WholeMachineRestored {
				t.Fatal("same-workspace continuation failed", report, err)
			}
			prefix := filepath.Join(target.engines, m.Record.JobID)
			before, err := os.Stat(prefix)
			if err != nil {
				t.Fatal(err)
			}
			recordPath := filepath.Join(target.records, m.Record.JobID+".json")
			recordBefore, err := os.Stat(recordPath)
			if err != nil {
				t.Fatal(err)
			}
			report, err = restoreWAFNativeEngine(context.Background(), component, control, pass, work, target)
			if err != nil || !report.EngineInstalled {
				t.Fatal("completed recovery replay failed", err)
			}
			after, _ := os.Stat(prefix)
			recordAfter, _ := os.Stat(recordPath)
			if !os.SameFile(before, after) || !os.SameFile(recordBefore, recordAfter) {
				t.Fatal("replay replaced complete managed engine")
			}
			raw, _ := os.ReadFile(recordPath)
			var got wafEngineBuildRecord
			if json.Unmarshal(raw, &got) != nil || got.TreeSHA != m.Record.TreeSHA {
				t.Fatal("registered engine does not match backup")
			}
		})
	}
}

func TestWAFNativeRecoveryRefusesForeignTargetsAndABI(t *testing.T) {
	for _, kind := range []string{"existing-engine", "existing-record", "wrong-nginx", "bad-abi", "changed-engine", "changed-record", "different-cipher", "unknown-phase", "changed-engine-parent", "changed-record-parent"} {
		t.Run(kind, func(t *testing.T) {
			component, control, pass, work, m, target := nativeRecoveryFixture(t)
			prefix := filepath.Join(target.engines, m.Record.JobID)
			recordPath := filepath.Join(target.records, m.Record.JobID+".json")
			switch kind {
			case "existing-engine":
				if err := os.Mkdir(prefix, 0755); err != nil {
					t.Fatal(err)
				}
			case "existing-record":
				if err := os.WriteFile(recordPath, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-nginx":
				target.check = func(context.Context, wafEngineBuildRecord) error { return errors.New("wrong binary") }
			case "bad-abi":
				target.probe = func(context.Context, string, string) error { return errors.New("ABI rejected") }
			default:
				if _, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "changed-engine":
					if err := os.WriteFile(filepath.Join(prefix, "LICENSE"), []byte("foreign"), 0644); err != nil {
						t.Fatal(err)
					}
				case "changed-record":
					if err := os.WriteFile(recordPath, []byte("foreign"), 0600); err != nil {
						t.Fatal(err)
					}
				case "different-cipher":
					raw, _ := json.Marshal(m)
					cipher, err := encryptSystemBundle(raw, restoreTestPass)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(component, cipher, 0600); err != nil {
						t.Fatal(err)
					}
				case "unknown-phase":
					journal := filepath.Join(work, "native-engine-recovery.json")
					raw, _ := os.ReadFile(journal)
					var j wafNativeRecoveryJournal
					if err := json.Unmarshal(raw, &j); err != nil {
						t.Fatal(err)
					}
					j.Phase = "unknown"
					raw, _ = json.Marshal(j)
					if err := os.WriteFile(journal, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "changed-engine-parent":
					if err := os.Rename(target.engines, target.engines+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(target.engines, 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.Chmod(target.engines, 0755); err != nil {
						t.Fatal(err)
					}
				case "changed-record-parent":
					if err := os.Rename(target.records, target.records+".retained"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(target.records, 0700); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target); err == nil {
				t.Fatal("foreign or unsafe recovery accepted")
			}
			if kind == "bad-abi" || kind == "wrong-nginx" {
				if _, err := os.Lstat(prefix); !os.IsNotExist(err) {
					t.Fatal("failed ABI published engine", err)
				}
				if _, err := os.Lstat(recordPath); !os.IsNotExist(err) {
					t.Fatal("failed ABI registered engine", err)
				}
			}
			if kind == "existing-record" || kind == "changed-record" {
				raw, _ := os.ReadFile(recordPath)
				if string(raw) != "foreign" {
					t.Fatal("foreign record changed")
				}
			}
			if kind == "changed-engine" {
				raw, _ := os.ReadFile(filepath.Join(prefix, "LICENSE"))
				if string(raw) != "foreign" {
					t.Fatal("changed engine was removed or overwritten")
				}
			}
			if kind == "different-cipher" {
				if _, err := os.Stat(prefix); err != nil {
					t.Fatal("different backup removed published engine")
				}
			}
		})
	}
}

func TestWAFNativeRecoveryRejectsUnexpectedManagedDirectories(t *testing.T) {
	if _, err := nativeRecoveryDirectory("", 0700); err == nil {
		t.Fatal("empty managed directory accepted")
	}
	if _, err := nativeRecoveryDirectory("/tmp/../var", 0700); err == nil {
		t.Fatal("unclean managed directory accepted")
	}
}

func TestWAFNativeRecoveryFinalPathABIFailureDoesNotRegisterEngine(t *testing.T) {
	component, control, pass, work, m, target := nativeRecoveryFixture(t)
	probes := 0
	target.probe = func(_ context.Context, prefix, _ string) error {
		probes++
		if prefix == filepath.Join(target.engines, m.Record.JobID) {
			return errors.New("final path dependency missing")
		}
		return nil
	}
	if _, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target); err == nil || probes != 2 {
		t.Fatal("final managed ABI failure not detected", err, probes)
	}
	if _, err := os.Stat(filepath.Join(target.records, m.Record.JobID+".json")); !os.IsNotExist(err) {
		t.Fatal("failed final ABI registered ready record", err)
	}
	prefix := filepath.Join(target.engines, m.Record.JobID)
	before, err := os.Stat(prefix)
	if err != nil {
		t.Fatal("owned failed engine was not retained", err)
	}
	target.probe = func(context.Context, string, string) error { return nil }
	report, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target)
	if err != nil || !report.EngineInstalled {
		t.Fatal("same journal could not finish final validation", err)
	}
	after, _ := os.Stat(prefix)
	if !os.SameFile(before, after) {
		t.Fatal("final ABI continuation replaced original engine")
	}
}

func TestWAFNativeRecoverySIGKILLPublication(t *testing.T) {
	if work := os.Getenv("PANEL_WAF_NATIVE_RECOVERY_CHILD"); work != "" {
		base := filepath.Dir(work)
		target := wafNativeRecoveryTarget{engines: filepath.Join(base, "engines"), records: filepath.Join(base, "records"),
			check: func(context.Context, wafEngineBuildRecord) error { return nil }, probe: func(context.Context, string, string) error { return nil },
			step: func(stage string) error {
				if stage == os.Getenv("PANEL_WAF_NATIVE_RECOVERY_KILL") {
					return unix.Kill(os.Getpid(), unix.SIGKILL)
				}
				return nil
			}}
		_, err := restoreWAFNativeEngine(context.Background(), filepath.Join(base, "engine.pwaf"), filepath.Join(base, "control.pbackup"), filepath.Join(base, "passphrase"), work, target)
		t.Fatal("owned child did not die at publication checkpoint", err)
	}
	for _, cut := range []string{"publishing-engine", "engine-renamed", "publishing-record", "record-published"} {
		t.Run(cut, func(t *testing.T) {
			component, control, pass, work, _, target := nativeRecoveryFixture(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestWAFNativeRecoverySIGKILLPublication$")
			cmd.Env = append(os.Environ(), "PANEL_WAF_NATIVE_RECOVERY_CHILD="+work, "PANEL_WAF_NATIVE_RECOVERY_KILL="+cut)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("owned child was not SIGKILLed", err, string(out))
			}
			report, err := restoreWAFNativeEngine(context.Background(), component, control, pass, work, target)
			if err != nil || !report.EngineInstalled || report.SiteProtectionApplied {
				t.Fatal("same-workspace recovery after SIGKILL failed", report, err)
			}
		})
	}
}
