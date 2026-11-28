//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestWAFHealthRequiresRunningSelectedNginx(t *testing.T) {
	for _, c := range []struct {
		name, status, exe     string
		queryFailure, healthy bool
	}{
		{name: "active-selected", status: "ActiveState=active\nMainPID=1234\n", healthy: true},
		{name: "stopped", status: "ActiveState=inactive\nMainPID=0\n"},
		{name: "failed", status: "ActiveState=failed\nMainPID=0\n"},
		{name: "missing-state", status: "MainPID=1234\n"},
		{name: "invalid-pid", status: "ActiveState=active\nMainPID=unknown\n"},
		{name: "zero-pid", status: "ActiveState=active\nMainPID=0\n"},
		{name: "query-failed", queryFailure: true},
		{name: "missing-process", status: "ActiveState=active\nMainPID=5678\n"},
		{name: "different-version", status: "ActiveState=active\nMainPID=1234\n", exe: "/usr/sbin/different-nginx"},
		{name: "deleted-binary", status: "ActiveState=active\nMainPID=1234\n", exe: "deleted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := sharedNginxWriterFixture(t, false)
			if err := s.applyWAF(context.Background(), nil, true, func(string) {}); err != nil {
				t.Fatal(err)
			}
			httpPath, serverPath := wafFiles(s)
			beforeHTTP, _ := os.ReadFile(httpPath)
			beforeServer, _ := os.ReadFile(serverPath)
			if c.exe != "" {
				path := s.systemPath("/proc/1234/exe")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				target := c.exe
				if target == "deleted" {
					target = s.Config.NginxBin + " (deleted)"
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			s.Config.Run = func(_ context.Context, binary string, args ...string) (string, error) {
				if binary == "/usr/bin/systemctl" && strings.Join(args, " ") == "show nginx --property=ActiveState,MainPID" {
					if c.queryFailure {
						return "", errors.New("state query failed")
					}
					return c.status, nil
				}
				if binary != s.Config.NginxBin || strings.Join(args, " ") != "-t -c "+s.Config.NginxConf {
					t.Fatal("status check executed mutation or different validator", binary, args)
				}
				return "syntax OK", nil
			}
			out := s.softwareStatus(context.Background(), "nginx-waf")
			if !out.Installed || !out.Enabled || out.Healthy != c.healthy {
				t.Fatal("WAF files or syntax mistaken for live protection", out)
			}
			if !out.Healthy && !strings.Contains(out.Detail, "核对") {
				t.Fatal("missing actionable status detail", out)
			}
			afterHTTP, _ := os.ReadFile(httpPath)
			afterServer, _ := os.ReadFile(serverPath)
			if string(beforeHTTP) != string(afterHTTP) || string(beforeServer) != string(afterServer) {
				t.Fatal("read-only status changed WAF configuration")
			}
		})
	}
}
