//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNginxInspectionRejectsUnsafeConfig(t *testing.T) {
	for _, kind := range []string{"symlink", "writable", "large", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "nginx.conf")
			switch kind {
			case "symlink":
				if err := os.Symlink("/etc/passwd", p); err != nil {
					t.Fatal(err)
				}
			case "writable":
				if err := os.WriteFile(p, []byte("events {}"), 0666); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, 0666); err != nil {
					t.Fatal(err)
				}
			case "large":
				if err := os.WriteFile(p, []byte(strings.Repeat("x", 256*1024+1)), 0600); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := readNginxMainConfig(p); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
}

func TestNginxInspectionReportsStoppedAndInvalidConfigHonestly(t *testing.T) {
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			return "MainPID=0\nActiveState=inactive\n", nil
		}
		if args[0] == "-v" {
			return "nginx version: nginx/1.22.1\n", nil
		}
		if len(args) != 3 || args[0] != "-t" || args[1] != "-c" {
			t.Fatalf("unexpected inspection command %v", args)
		}
		return "nginx: configuration file test failed", errors.New("exit 1")
	})
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	content := "events {}\nhttp {}\n"
	if err := os.WriteFile(s.Config.NginxConf, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := s.inspectNginx(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out["service_state"] != "inactive" || out["main_pid"] != 0 || out["selection_matches_process"] != false || out["config_check_ok"] != false || out["config_content"] != content {
		t.Fatal(out)
	}
	after, err := os.ReadFile(s.Config.NginxConf)
	if err != nil || string(after) != content {
		t.Fatal("inspection changed config", err)
	}
}

func TestNginxInspectionDoesNotInventMissingServiceState(t *testing.T) {
	s := testService(t, func(context.Context, string, ...string) (string, error) { return "", nil })
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := s.inspectNginx(context.Background()); err == nil || out != nil {
		t.Fatal("missing service state reported as valid", out, err)
	}
}

func TestNginxInspectionAllowsSlowNativeConfigurationCheck(t *testing.T) {
	checked := false
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			return "MainPID=0\nActiveState=inactive\n", nil
		}
		if args[0] == "-v" {
			return "nginx version: nginx/1.30.4\n", nil
		}
		if len(args) != 3 || args[0] != "-t" || args[1] != "-c" {
			t.Fatalf("unexpected inspection command %v", args)
		}
		select {
		case <-time.After(6 * time.Second):
			checked = true
			return "nginx: configuration file test is successful", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := s.inspectNginx(context.Background())
	if err != nil || !checked || out["config_check_ok"] != true {
		t.Fatalf("slow native validation did not finish: checked=%v out=%v err=%v", checked, out, err)
	}
	if out["service_state"] != "inactive" || out["selection_matches_process"] != false {
		t.Fatalf("successful syntax check invented a running service: %v", out)
	}
}

func TestNginxInspectionHonorsCallerDeadline(t *testing.T) {
	validating := false
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			return "MainPID=0\nActiveState=inactive\n", nil
		}
		if args[0] == "-v" {
			return "nginx version: nginx/1.30.4\n", nil
		}
		validating = true
		<-ctx.Done()
		return "", ctx.Err()
	})
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	out, err := s.inspectNginx(ctx)
	if !validating || out != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("inspection extended caller deadline: validating=%v out=%v err=%v elapsed=%v", validating, out, err, time.Since(start))
	}
}
