//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFail2banStatusParser(t *testing.T) {
	if names := parseFail2banJails("Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n"); len(names) != 2 || names[0] != "sshd" || names[1] != "nginx-http-auth" {
		t.Fatalf("jails: %+v", names)
	}
	jail := parseFail2banJail("sshd", "|- Currently banned:\t2\n|- Total banned:\t5\n`- Banned IP list:\t192.0.2.15 2001:db8::3\n")
	if jail.CurrentlyBanned != 2 || jail.TotalBanned != 5 || len(jail.BannedIPs) != 2 {
		t.Fatalf("jail: %+v", jail)
	}
}

func TestFail2banCheckedInventoryRejectsIncompleteLists(t *testing.T) {
	for _, output := range []string{"Number of jail: 0\nJail list:\n", "Number of jail: 2\nJail list: sshd, nginx-http-auth\n"} {
		if _, err := checkedFail2banJails(output); err != nil {
			t.Fatal(err)
		}
	}
	for _, output := range []string{"", "Jail list: sshd\n", "Number of jail: 1\n", "Number of jail: 2\nJail list: sshd\n", "Number of jail: 0\nJail list: invalid!\n", "Number of jail: 2\nJail list: sshd, sshd\n", "Number of jail: 21\nJail list: sshd\n", "Number of jail: -1\nJail list:\n", "Number of jail: 0\nNumber of jail: 0\nJail list:\n", "Number of jail: 0\nJail list:\nJail list:\n"} {
		if _, err := checkedFail2banJails(output); err == nil {
			t.Fatal("incomplete inventory accepted", output)
		}
	}
}

func TestFail2banCheckedJailRejectsUnknownCounts(t *testing.T) {
	good := "Currently banned: 1\nTotal banned: 5\nBanned IP list: 192.0.2.15\n"
	if jail, err := checkedFail2banJail("sshd", good); err != nil || jail.CurrentlyBanned != 1 || jail.TotalBanned != 5 {
		t.Fatal(jail, err)
	}
	for _, output := range []string{"", "Currently banned: 0\nTotal banned: 0\n", strings.Replace(good, "Currently banned: 1", "Currently banned: invalid", 1), strings.Replace(good, "Total banned: 5", "Total banned: -1", 1), strings.Replace(good, "192.0.2.15", "bad-ip", 1), strings.Replace(good, "Currently banned: 1", "Currently banned: 2", 1), good + "Total banned: 5\n", "Currently banned: 2\nTotal banned: 5\nBanned IP list: 192.0.2.15 ::ffff:192.0.2.15\n", "Currently banned: 501\nTotal banned: 501\nBanned IP list: " + strings.Repeat("192.0.2.15 ", 501)} {
		if _, err := checkedFail2banJail("sshd", output); err == nil {
			t.Fatal("unknown count became verified zero", output[:min(len(output), 120)])
		}
	}
}

func TestFail2banPartialReadRemainsExplicitlyUnverified(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "fail2ban-client"), []byte("#!/bin/sh\nexit 99\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	for _, malformed := range []bool{false, true} {
		t.Run(map[bool]string{false: "command-timeout", true: "malformed-status"}[malformed], func(t *testing.T) {
			s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "systemctl" {
					return "active", nil
				}
				if name == "fail2ban-client" && len(args) == 3 && args[0] == "get" && args[1] == "sshd" {
					if args[2] == "maxretry" {
						return "5", nil
					}
					return "600", nil
				}
				if name != "fail2ban-client" || len(args) == 0 || args[0] != "status" {
					t.Fatal("unexpected command", name, args)
				}
				if len(args) == 1 {
					return "Number of jail: 2\nJail list: sshd, nginx-http-auth\n", nil
				}
				if args[1] == "sshd" {
					return "Currently banned: 0\nTotal banned: 3\nBanned IP list:\n", nil
				}
				if malformed {
					return "unrecognized status", nil
				}
				return "", errors.New("observation timed out")
			})
			out := s.fail2banStatus(httptest.NewRequest("GET", "/", nil))
			if !out.Installed || !out.Active || len(out.Jails) != 1 || out.Jails[0].TotalBanned != 3 || !strings.Contains(out.Detail, "不完整") {
				t.Fatal("partial read presented as complete protection", out)
			}
		})
	}
}
