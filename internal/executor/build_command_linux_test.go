//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildCommandRealTerminationReasons(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root acceptance")
	}
	account, err := user.Lookup("panel-build")
	if err != nil {
		t.Fatal("isolated panel-build account required", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"deadline", "cancel", "exit_failure", "success"} {
		t.Run(mode, func(t *testing.T) {
			dir, err := os.MkdirTemp("/var/tmp", "panel-build-command-acceptance-")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chown(dir, os.Geteuid(), os.Getegid()); _ = os.RemoveAll(dir) }()
			if err := os.Chmod(dir, 0750); err != nil {
				t.Fatal(err)
			}

			if err := os.Chown(dir, uid, gid); err != nil {
				t.Fatal(err)
			}
			logDirectory := privateFixtureDir(t)
			log := filepath.Join(logDirectory, "build.log")
			pidPath := filepath.Join(dir, "child.pid")
			ctx := context.Background()
			var cancel context.CancelFunc = func() {}
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
			} else if mode == "cancel" {
				ctx, cancel = context.WithCancel(ctx)
			}
			defer cancel()
			ready := make(chan error, 1)
			if mode == "cancel" {
				go func() {
					deadline := time.Now().Add(5 * time.Second)
					for time.Now().Before(deadline) {
						if b, e := os.ReadFile(pidPath); e == nil && len(b) > 0 {
							cancel()
							ready <- nil
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
					cancel()
					ready <- errors.New("real child readiness not observed")
				}()
			}
			script := `sleep 30 & child=$!; echo "$child" > "$1"; wait "$child"`
			if mode == "exit_failure" {
				script = "echo real-compiler-failure; exit 7"
			} else if mode == "success" {
				script = "echo real-build-success"
			}
			err = buildCommand(ctx, dir, log, "/bin/sh", "-c", script, "build-acceptance", pidPath)
			switch mode {
			case "deadline", "cancel":
				want, label := context.DeadlineExceeded, "构建超时"
				if mode == "cancel" {
					if err := <-ready; err != nil {
						t.Fatal(err)
					}
					want, label = context.Canceled, "构建已取消"
				}
				if !errors.Is(err, want) || !strings.Contains(err.Error(), label) || !strings.Contains(err.Error(), log) {
					t.Fatalf("real %s reason lost: %v", mode, err)
				}
				b, e := os.ReadFile(pidPath)
				if e != nil {
					t.Fatal("real child did not start", e)
				}
				pid, e := strconv.Atoi(strings.TrimSpace(string(b)))
				if e != nil {
					t.Fatal(e)
				}
				// Killed descendants may briefly remain as zombies until reaped;
				// neither an absent process nor a zombie can continue compiling.
				deadline := time.Now().Add(3 * time.Second)
				for {
					state, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
					if os.IsNotExist(e) {
						break
					}
					if e != nil {
						t.Fatal(e)
					}
					parts := strings.Fields(string(state)[strings.LastIndex(string(state), ")")+1:])
					if len(parts) > 0 && parts[0] == "Z" {
						break
					}
					if !time.Now().Before(deadline) {
						t.Fatalf("compiler descendant still active after bounded drain: %s", state)
					}
					time.Sleep(10 * time.Millisecond)
				}
			case "exit_failure":
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 7 || strings.Contains(err.Error(), "构建超时") || strings.Contains(err.Error(), "构建已取消") {
					t.Fatalf("ordinary command failure misclassified: %v", err)
				}
			case "success":
				if err != nil {
					t.Fatal(err)
				}
				b, e := os.ReadFile(log)
				if e != nil || !strings.Contains(string(b), "real-build-success") {
					t.Fatalf("real successful output not preserved: %q %v", b, e)
				}
			}
		})
	}
}
