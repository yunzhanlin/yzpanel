//go:build linux

package executor

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func nginxRestartObservation(active, sub, pid, job, result string) string {
	return "ActiveState=" + active + "\nSubState=" + sub + "\nMainPID=" + pid + "\nJob=" + job + "\nResult=" + result + "\n"
}

func TestNginxRestartWaitsForOriginalJobAndDifferentMaster(t *testing.T) {
	old := nginxRestartObservation("active", "running", "11", "", "success")
	observations := []string{old, old, nginxRestartObservation("deactivating", "stop-sigterm", "11", "91", "success"), nginxRestartObservation("activating", "start", "0", "91", "success"), nginxRestartObservation("active", "running", "12", "91", "success"), nginxRestartObservation("active", "running", "12", "", "success")}
	reads, submissions := 0, 0
	err := restartNginx(context.Background(), func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary != "/usr/bin/systemctl" {
			t.Fatal(binary)
		}
		if reflect.DeepEqual(args, []string{"--no-block", "restart", "nginx"}) {
			submissions++
			if submissions != 1 || reads != 1 {
				t.Fatal("queued a replacement restart", submissions, reads)
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) < 95*time.Second || time.Until(deadline) > 101*time.Second {
				t.Fatal("native lifecycle does not have its bounded observation window")
			}
			return "", nil
		}
		if !reflect.DeepEqual(args, []string{"show", "nginx", "--property=ActiveState,SubState,MainPID,Job,Result"}) || reads >= len(observations) {
			t.Fatal(args, reads)
		}
		out := observations[reads]
		reads++
		return out, nil
	})
	if err != nil || submissions != 1 || reads != len(observations) {
		t.Fatal(err, submissions, reads)
	}
}

func TestNginxRestartRejectsUnknownInitialStateBeforeSubmission(t *testing.T) {
	valid := nginxRestartObservation("active", "running", "11", "", "success")
	for name, output := range map[string]string{
		"missing":       "ActiveState=active\nMainPID=11\n",
		"duplicate":     valid + "MainPID=12\n",
		"negative":      strings.Replace(valid, "MainPID=11", "MainPID=-1", 1),
		"invalid":       strings.Replace(valid, "MainPID=11", "MainPID=unknown", 1),
		"unknown-field": valid + "Unexpected=value\n",
		"pending-job":   strings.Replace(valid, "Job=\n", "Job=91\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			err := restartNginx(context.Background(), func(_ context.Context, _ string, args ...string) (string, error) {
				if len(args) == 0 || args[0] != "show" {
					t.Fatal("submitted restart with incomplete state", args)
				}
				return output, nil
			})
			if err == nil {
				t.Fatal("unknown service state accepted")
			}
		})
	}
}

func TestNginxRestartHonorsShortCallerDeadlineWithoutReplacement(t *testing.T) {
	for _, pid := range []string{"11", "0"} {
		t.Run(pid, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
			defer cancel()
			submissions, reads := 0, 0
			start := time.Now()
			err := restartNginx(ctx, func(_ context.Context, _ string, args ...string) (string, error) {
				if args[0] == "--no-block" {
					submissions++
					return "", nil
				}
				reads++
				if reads == 1 {
					return nginxRestartObservation("active", "running", "11", "", "success"), nil
				}
				return nginxRestartObservation("active", "running", pid, "", "success"), nil
			})
			if !errors.Is(err, context.DeadlineExceeded) || submissions != 1 || time.Since(start) > time.Second {
				t.Fatal("short deadline or unverified master ignored", err, submissions)
			}
		})
	}
}

func TestNginxRestartReportsOriginalFailureWithoutResubmission(t *testing.T) {
	for _, kind := range []string{"submission-unknown", "read-error", "failed", "inactive"} {
		t.Run(kind, func(t *testing.T) {
			reads, submissions := 0, 0
			err := restartNginx(context.Background(), func(_ context.Context, _ string, args ...string) (string, error) {
				if args[0] == "--no-block" {
					submissions++
					if kind == "submission-unknown" {
						return "", errors.New("D-Bus reply lost")
					}
					return "", nil
				}
				reads++
				if reads == 1 {
					return nginxRestartObservation("active", "running", "11", "", "success"), nil
				}
				if kind == "read-error" {
					return "", errors.New("state unavailable")
				}
				return nginxRestartObservation(kind, "dead", "0", "", "exit-code"), nil
			})
			if err == nil || submissions != 1 {
				t.Fatal("failed/unknown restart accepted or replayed", err, submissions)
			}
		})
	}
}

func TestNginxRestartCanceledBeforeAdmissionDoesNotIssueCommands(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := restartNginx(ctx, func(context.Context, string, ...string) (string, error) {
		t.Fatal("canceled restart issued a command")
		return "", nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
