//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestWAFColdRestartOrdersOneStopKillAndStartWithOriginalManagerJobs(t *testing.T) {
	for _, kind := range []string{"success", "inactive", "prior-start-job", "kill-raced-exit", "freeze-response-lost", "stop-response-lost", "identity-changed", "stop-not-inactive", "start-response-lost", "start-failed", "same-PID"} {
		t.Run(kind, func(t *testing.T) {
			phase, priorRead := "before", false
			counts := map[string]int{}
			run := func(ctx context.Context, cmd string, args ...string) (string, error) {
				if cmd != "/usr/bin/systemctl" || len(args) == 0 {
					t.Fatal("unfixed cold control command", cmd, args)
				}
				joined := strings.Join(args, " ")
				if args[0] == "show" {
					state, sub, pid, result, job := "active", "running", 10, "success", ""
					if kind == "prior-start-job" && !priorRead {
						priorRead, job = true, "/org/freedesktop/systemd1/job/1"
					}
					if phase == "before" && kind == "inactive" {
						state, sub, pid = "inactive", "dead", 0
					}
					if phase == "stopping" {
						state, sub, job = "deactivating", "stop-sigterm", "/org/freedesktop/systemd1/job/2"
						if kind == "identity-changed" {
							pid = 999
						}
					}
					if phase == "stopped" {
						state, sub, pid = "inactive", "dead", 0
						if kind == "stop-not-inactive" {
							state, sub, pid = "active", "running", 10
						}
					}
					if phase == "starting" {
						pid = 20
						if kind == "start-failed" {
							state, sub, pid, result = "failed", "failed", 0, "exit-code"
						} else if kind == "same-PID" {
							pid = 10
						}
					}
					return fmt.Sprintf("ActiveState=%s\nSubState=%s\nMainPID=%d\nJob=%s\nResult=%s\n", state, sub, pid, job, result), nil
				}
				counts[joined]++
				switch joined {
				case "kill --kill-who=all --signal=SIGSTOP nginx":
					if phase != "before" {
						t.Fatal("pause did not precede the first stop")
					}
					phase = "frozen"
					if kind == "freeze-response-lost" {
						return "", errors.New("owned pause reply lost")
					}
				case "--no-block stop nginx":
					if phase != "frozen" {
						t.Fatal("stop could execute unpaused old destructors")
					}
					phase = "stopping"
					if kind == "stop-response-lost" {
						return "", errors.New("owned stop reply lost")
					}
				case "kill --kill-who=all --signal=SIGKILL nginx":
					if phase != "stopping" {
						t.Fatal("kill preceded manager stop")
					}
					phase = "stopped"
					if kind == "kill-raced-exit" {
						return "", errors.New("unit already exited")
					}
				case "--no-block start nginx":
					if phase != "stopped" && !(phase == "before" && kind == "inactive") {
						t.Fatal("start before stopped proof", phase)
					}
					phase = "starting"
					if kind == "start-response-lost" {
						return "", errors.New("owned start reply lost")
					}
				default:
					t.Fatal("unexpected control operation", joined)
				}
				return "", nil
			}
			err := restartNginxCold(context.Background(), run)
			ok := kind == "success" || kind == "inactive" || kind == "prior-start-job" || kind == "kill-raced-exit"
			if ok != (err == nil) {
				t.Fatal("wrong cold restart result", kind, err)
			}
			for _, n := range counts {
				if n != 1 {
					t.Fatal("original manager mutation replayed", counts)
				}
			}
			if kind == "identity-changed" && counts["kill --kill-who=all --signal=SIGKILL nginx"] != 0 {
				t.Fatal("unrecognized main process was killed")
			}
		})
	}
}

func TestWAFColdCanceledAfterFreezeLeavesRecoveryOwnerAndQueuesNoStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mutations := 0
	err := restartNginxCold(ctx, func(ctx context.Context, name string, args ...string) (string, error) {
		if args[0] == "show" {
			return "ActiveState=active\nSubState=running\nMainPID=10\nJob=\nResult=success\n", nil
		}
		if strings.Join(args, " ") != "kill --kill-who=all --signal=SIGSTOP nginx" {
			t.Fatal("canceled producer queued a second mutation", args)
		}
		mutations++
		cancel()
		return "", nil
	})
	if !errors.Is(err, context.Canceled) || mutations != 1 {
		t.Fatal("pause cancellation not handed to persisted recovery", mutations, err)
	}
}

func TestWAFColdRestartCanceledPriorJobNeverQueuesAnotherMutation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	err := restartNginxCold(ctx, func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		if args[0] != "show" {
			t.Fatal("new mutation while original manager job still pending", args)
		}
		cancel()
		return "ActiveState=activating\nSubState=start-pre\nMainPID=0\nJob=/org/freedesktop/systemd1/job/7\nResult=success\n", nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("caller cancellation ignored", calls, err)
	}
}
