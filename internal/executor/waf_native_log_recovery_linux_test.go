//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nativeLogRecoveryFixture(t *testing.T) (verifiedSystemBundle, WAFNativeLogReport, string, string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root private history publication")
	}
	v, m, files := nativeHistoryFixture(t)
	raw, _ := json.Marshal(m)
	_, r, err := decodeWAFNativeLogManifest(raw, v)
	if err != nil {
		t.Fatal(err)
	}
	r.CipherSHA256 = strings.Repeat("b", 64)
	r.CipherBytes = 1024
	base := privateFixtureDir(t)
	stage := filepath.Join(base, "history-stage")
	work := filepath.Join(base, "work")
	target := filepath.Join(base, "var/lib/panel-waf/recovered-history")
	for _, p := range []string{stage, work, target, filepath.Join(stage, "archives")} {
		if err = os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	files["manifest.json"] = raw
	files["archives/"+m.Members[1].Archive.ID+".json"] = m.Members[1].Index
	for name, data := range files {
		if err = os.WriteFile(filepath.Join(stage, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return v, r, stage, work, target
}

func TestNativeLogHistoryPublishesExactDirectoryAndReplaysReadOnly(t *testing.T) {
	v, r, stage, work, target := nativeLogRecoveryFixture(t)
	before, err := os.Stat(stage)
	if err != nil {
		t.Fatal(err)
	}
	result, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil)
	if err != nil || !result.HistoryRestored || result.TargetCurrentLogReplaced || result.WholeMachineRestored {
		t.Fatal(result, err)
	}
	group := filepath.Join(target, r.CipherSHA256)
	after, err := os.Stat(group)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("publication replaced staged inode", err)
	}
	journal, err := os.Stat(filepath.Join(work, "native-log-recovery.json"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil)
	if err != nil || again != result {
		t.Fatal(again, err)
	}
	journalAfter, err := os.Stat(filepath.Join(work, "native-log-recovery.json"))
	if err != nil || !os.SameFile(journal, journalAfter) || journal.ModTime() != journalAfter.ModTime() {
		t.Fatal("replay rewrote receipt")
	}
	if _, err = os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old staging path remains")
	}
}

func TestNativeLogHistoryRejectsAlteredContentSameTotalsAndUnknownTargets(t *testing.T) {
	for _, kind := range []string{"same-size-log", "altered-manifest-same-total", "unknown-file", "linked-file", "wrong-mode", "foreign-existing-target", "parent-replaced", "wrong-component", "changed-complete", "extra-complete-file"} {
		t.Run(kind, func(t *testing.T) {
			v, r, stage, work, target := nativeLogRecoveryFixture(t)
			if kind == "parent-replaced" {
				_, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, func(point string) error {
					if point == "prepared" {
						return errors.New("cut")
					}
					return nil
				})
				if err == nil {
					t.Fatal("fixture cut absent")
				}
				if err = os.Rename(target, target+"-original"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(target, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "changed-complete" || kind == "extra-complete-file" {
				if _, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil); err != nil {
					t.Fatal(err)
				}
				stage = filepath.Join(target, r.CipherSHA256)
			}
			switch kind {
			case "same-size-log", "changed-complete":
				p := filepath.Join(stage, "current.log")
				data, _ := os.ReadFile(p)
				if err := os.WriteFile(p, []byte(strings.Repeat("x", len(data))), 0600); err != nil {
					t.Fatal(err)
				}
			case "altered-manifest-same-total":
				p := filepath.Join(stage, "manifest.json")
				data, _ := os.ReadFile(p)
				var m wafNativeLogManifest
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				m.Members[0].SHA256 = strings.Repeat("c", 64)
				data, _ = json.Marshal(m)
				if err := os.WriteFile(p, data, 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown-file", "extra-complete-file":
				if err := os.WriteFile(filepath.Join(stage, "extra"), []byte("unknown"), 0600); err != nil {
					t.Fatal(err)
				}
			case "linked-file":
				p := filepath.Join(stage, "current.log")
				if err := os.Rename(p, p+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("current.log-original", p); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				if err := os.Chmod(filepath.Join(stage, "current.log"), 0644); err != nil {
					t.Fatal(err)
				}
			case "foreign-existing-target":
				if err := os.Mkdir(filepath.Join(target, r.CipherSHA256), 0700); err != nil {
					t.Fatal(err)
				}
			case "wrong-component":
				r.CipherSHA256 = strings.Repeat("c", 64)
			}
			inputStage := stage
			if kind == "changed-complete" || kind == "extra-complete-file" {
				inputStage = filepath.Join(filepath.Dir(work), "history-stage")
			}
			if kind == "wrong-component" {
				// Bind the original component before changing the receipt input.
				r.CipherSHA256 = strings.Repeat("b", 64)
				_, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, func(point string) error { return errors.New("cut") })
				if err == nil {
					t.Fatal("fixture cut absent")
				}
				r.CipherSHA256 = strings.Repeat("c", 64)
			}
			_, err := publishNativeLogHistory(context.Background(), v, r, inputStage, work, target, nil)
			if err == nil {
				t.Fatal("changed or unknown history accepted")
			}
		})
	}
}

func TestNativeLogHistorySIGKILLPublicationHelper(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_LOG_CUT_CHILD") != "1" {
		return
	}
	var input struct {
		Files                    map[string][]byte
		Report                   WAFNativeLogReport
		Stage, Work, Target, Cut string
	}
	raw, err := os.ReadFile(os.Getenv("PANEL_NATIVE_LOG_CUT_INPUT"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	v := verifiedSystemBundle{files: input.Files, digest: input.Report.ControlSHA256}
	_, err = publishNativeLogHistory(context.Background(), v, input.Report, input.Stage, input.Work, input.Target, func(point string) error {
		if point == input.Cut {
			return syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return nil
	})
	t.Fatal("expected real process SIGKILL", err)
}

func TestNativeLogHistorySIGKILLResumesSameStagedInode(t *testing.T) {
	for _, cut := range []string{"prepared", "publishing", "renamed"} {
		t.Run(cut, func(t *testing.T) {
			v, r, stage, work, target := nativeLogRecoveryFixture(t)
			before, err := os.Stat(stage)
			if err != nil {
				t.Fatal(err)
			}
			input := struct {
				Files                    map[string][]byte
				Report                   WAFNativeLogReport
				Stage, Work, Target, Cut string
			}{v.files, r, stage, work, target, cut}
			raw, _ := json.Marshal(input)
			path := filepath.Join(filepath.Dir(work), "cut-input.json")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestNativeLogHistorySIGKILLPublicationHelper$")
			cmd.Env = append(os.Environ(), "PANEL_NATIVE_LOG_CUT_CHILD=1", "PANEL_NATIVE_LOG_CUT_INPUT="+path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || !exit.Sys().(syscall.WaitStatus).Signaled() || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("child did not hit declared kill boundary", err, string(out))
			}
			result, err := publishNativeLogHistory(context.Background(), v, r, stage, work, target, nil)
			if err != nil || !result.HistoryRestored {
				t.Fatal(result, err)
			}
			after, err := os.Stat(filepath.Join(target, r.CipherSHA256))
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("resume changed directory inode", err)
			}
		})
	}
}
