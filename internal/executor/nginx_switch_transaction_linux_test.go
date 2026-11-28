//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNginxSwitchTransactionEveryFailureRetainsWholeProtectionAndDeadline(t *testing.T) {
	for _, kind := range []string{"success", "initial-save", "initial-save-after-write", "cancel-before-save", "timer-start", "target-test", "activation", "live-proof", "commit-before-write", "commit-after-write", "restore-failure", "cancel-after-publish", "timer-stop"} {
		t.Run(kind, func(t *testing.T) {
			s, g := nginxWAFGuardFixture(t)
			dir := filepath.Join(s.Config.StateDir, "nginx-switches")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, g.JobID+".json")
			events := []string{}
			timer, activated := false, false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.Config.Run = func(_ context.Context, _ string, _ ...string) (string, error) {
				if kind == "target-test" {
					return "", errors.New("target -t rejected")
				}
				return "", nil
			}
			save := func(record nginxGuard) error {
				if err := validateNginxGuard(s, record); err != nil {
					return err
				}
				if kind == "initial-save" && record.State == "pending" {
					return errors.New("pending write failed")
				}
				if kind == "commit-before-write" && record.State == "committed" {
					return errors.New("commit write failed")
				}
				data, _ := json.Marshal(record)
				if err := atomicWrite(path, data, 0600); err != nil {
					return err
				}
				events = append(events, "save-"+record.State)
				if kind == "initial-save-after-write" && record.State == "pending" {
					return errors.New("pending renamed, directory sync failed")
				}
				if kind == "commit-after-write" && record.State == "committed" {
					return errors.New("directory sync failed after rename")
				}
				return nil
			}
			actions := nginxSwitchActions{
				Save: save,
				Timer: func(_ context.Context, start bool) error {
					if start {
						if err := s.nginxWAFFilesMatch(g, false); err != nil {
							t.Fatal("active files changed before deadline armed", err)
						}
						if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("pending record was saved before independent deadline", err)
						}
						events = append(events, "timer-start")
						if kind == "timer-start" {
							return errors.New("timer unavailable")
						}
						timer = true
						if kind == "cancel-before-save" {
							cancel()
						}
					} else {
						events = append(events, "timer-stop")
						if kind == "timer-stop" {
							return errors.New("timer stop unavailable")
						}
						timer = false
					}
					return nil
				},
				Publish: func(c context.Context) error {
					if !timer {
						t.Fatal("publish before recovery armed")
					}
					if _, err := readNginxGuardWithService(s, dir, g.JobID); err != nil {
						t.Fatal("publish without complete durable guard", err)
					}
					events = append(events, "publish")
					err := s.publishNginxWAFFiles(c, g)
					if kind == "cancel-after-publish" {
						cancel()
					}
					return err
				},
				Activate: func(context.Context) error {
					events = append(events, "activate")
					if kind == "activation" {
						return errors.New("restart failed")
					}
					activated = true
					return nil
				},
				Verify: func(context.Context) error {
					events = append(events, "verify")
					if !activated {
						t.Fatal("verified before activation")
					}
					if kind == "live-proof" || kind == "restore-failure" {
						return errors.New("native runtime proof failed")
					}
					// These adapters use actual fixture files, not real Nginx/systemd.
					// Production confirmation checks engine identity + HTTP first.
					for _, c := range g.WAF.Files.Changes {
						if c.Path == s.softwareManifestPath("nginx-waf") {
							if ok, e := s.nginxWAFTransactionService().wafCurrentMatches(c, false); e != nil || !ok {
								t.Fatal("manifest acknowledged before live verification", e)
							}
							if err := wafApplyChange(c, true); err != nil {
								return err
							}
						}
					}
					return s.nginxWAFFilesMatch(g, true)
				},
				Restore: func(c context.Context, pending nginxGuard) error {
					events = append(events, "restore")
					if pending.State != "pending" {
						t.Fatal("commit failure passed terminal state to rollback; would skip recovery")
					}
					if _, ok := c.Deadline(); !ok || c.Err() != nil {
						t.Fatal("rollback reused failed request context")
					}
					if deadline, _ := c.Deadline(); time.Until(deadline) < 65*time.Second {
						t.Fatal("rollback cannot cover native validation, restart observation and live proof")
					}
					if kind == "restore-failure" {
						return errors.New("independent recovery must retry")
					}
					if err := s.restoreNginxWAFGuardFiles(pending); err != nil {
						return err
					}
					pending.State = "rolled_back"
					return save(pending)
				},
			}
			result, err := executeNginxSwitchTransaction(ctx, g, core.ApplyResult{}, actions)
			success := kind == "success" || kind == "timer-stop"
			if (err == nil) != success {
				t.Fatal("wrong transaction result", kind, result, err, events)
			}
			if kind == "initial-save" {
				if !timer || strings.Join(events, ",") != "timer-start" {
					t.Fatal("uncertain save disabled independent deadline or changed active state", events)
				}
				if e := s.nginxWAFFilesMatch(g, false); e != nil {
					t.Fatal(e)
				}
				return
			}
			stored, e := readNginxGuardWithService(s, dir, g.JobID)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "initial-save-after-write" || kind == "cancel-before-save" {
				want := "pending"
				if kind == "cancel-before-save" {
					want = "aborted"
				}
				if !timer || stored.State != want || strings.Contains(strings.Join(events, ","), "publish") {
					t.Fatal("early interruption lost deadline or published", stored.State, events)
				}
				if err := s.nginxWAFFilesMatch(g, false); err != nil {
					t.Fatal(err)
				}
				return
			}
			if kind == "timer-start" {
				if stored.State != "aborted" || timer || result.Nginx != nil {
					t.Fatal("timer refusal still activated", stored.State, result, events)
				}
				if e := s.nginxWAFFilesMatch(g, false); e != nil {
					t.Fatal(e)
				}
				return
			}
			if kind == "restore-failure" {
				if !timer || stored.State != "pending" || result.Restored || result.Status != "needs_attention" || result.Nginx != nil {
					t.Fatal("failed compensation disabled deadline or claimed success", result, stored.State, events)
				}
				return
			}
			if success {
				if stored.State != "committed" || result.Status != "running" || result.Nginx == nil || result.Restored {
					t.Fatal("missing committed receipt", result, stored.State, events)
				}
				if e := s.nginxWAFFilesMatch(g, true); e != nil {
					t.Fatal(e)
				}
			} else {
				if stored.State != "rolled_back" || !result.Restored || result.Status != "restored" || result.Nginx != nil {
					t.Fatal("incomplete restoration acknowledged", result, stored.State, events)
				}
				if e := s.nginxWAFFilesMatch(g, false); e != nil {
					t.Fatal(e)
				}
			}
			if timer && kind != "timer-stop" {
				t.Fatal("deadline remained after confirmed commit/restore", events)
			}
			if kind == "cancel-after-publish" && strings.Contains(strings.Join(events, ","), "activate") {
				t.Fatal("cancelled caller restarted service", events)
			}
		})
	}
}

func TestNginxSwitchTransactionRejectsMissingActionsBeforeAnyPublication(t *testing.T) {
	_, g := nginxWAFGuardFixture(t)
	if _, err := executeNginxSwitchTransaction(context.Background(), g, core.ApplyResult{}, nginxSwitchActions{}); err == nil {
		t.Fatal("missing recovery actions admitted")
	}
}
