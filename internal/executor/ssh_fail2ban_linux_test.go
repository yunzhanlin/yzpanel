//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSHBansParseActualCLIFormatAndRejectIncompleteLists(t *testing.T) {
	start := "2026-10-22 07:00:00"
	raw := "2001:db8::1 \t" + start + " + -1 = 9999-12-31 23:59:59\n192.0.2.10 \t" + start + " + 600 = 2026-10-22 07:10:00\n"
	witnesses, err := parseSSHBans(raw, time.UTC)
	end := time.Date(2026, 10, 22, 7, 10, 0, 0, time.UTC).Unix()
	if err != nil || len(witnesses) != 2 || witnesses[0].IP != "192.0.2.10" || witnesses[0].ExpiresAt != end || witnesses[1].ExpiresAt != 0 {
		t.Fatal(witnesses, err)
	}
	for _, invalid := range []string{
		"192.0.2.10", raw + raw,
		strings.Replace(raw, "07:10:00", "07:09:59", 1),
		strings.Replace(raw, "192.0.2.10", "invalid-ip", 1),
		strings.Replace(raw, "2026-10-22 07:00:00", "2026-99-22 07:00:00", 1),
		strings.Repeat(" ", 128*1024+1),
	} {
		if _, err := parseSSHBans(invalid, time.UTC); err == nil {
			t.Fatal("incomplete ban list accepted")
		}
	}
	large := ""
	for i := 0; i < 501; i++ {
		large += fmt.Sprintf("2001:db8::%x \t%s + 600 = 2026-10-22 07:10:00\n", i, start)
	}
	if _, err := parseSSHBans(large, time.UTC); err == nil {
		t.Fatal("unbounded ban list accepted")
	}
}

func TestSSHBansPreservePermanentAndRemainingDurationWithoutRebanning(t *testing.T) {
	before := []sshBanWitness{{IP: "192.0.2.1", ExpiresAt: 1100}, {IP: "2001:db8::1"}}
	for _, tc := range []struct {
		name  string
		after []sshBanWitness
		now   int64
		want  bool
	}{
		{"same", before, 1000, true},
		{"missing", before[1:], 1000, false},
		{"expired", before[1:], 1101, true},
		{"final-second", before[1:], 1100, false},
		{"shortened", []sshBanWitness{{IP: "192.0.2.1", ExpiresAt: 1099}, {IP: "2001:db8::1"}}, 1000, false},
		{"permanent-changed", []sshBanWitness{{IP: "192.0.2.1", ExpiresAt: 1100}, {IP: "2001:db8::1", ExpiresAt: 1200}}, 1000, false},
		{"permanent-missing", before[:1], 2000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sshBansPreserved(before, tc.after, tc.now); got != tc.want {
				t.Fatal(got, tc.want)
			}
		})
	}
}

func TestSSHBansNativePrivateJailNamespaceHelper(t *testing.T) {
	if os.Getenv("PANEL_SSH_F2B_NAMESPACE_HELPER") != "1" {
		t.Skip("separate private Fail2ban network namespace only")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || current == os.Getenv("PANEL_SSH_F2B_PARENT_NAMESPACE") {
		t.Fatal("private jail is not isolated from host filtering", err)
	}
	s := sshPreviewFixture(t)
	dir := filepath.Join(s.Config.StateDir, "private-fail2ban")
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"action.d", "filter.d"} {
		if err = os.Symlink("/etc/fail2ban/"+name, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	config, err := os.ReadFile("/etc/fail2ban/fail2ban.conf")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); e != nil {
			t.Fatal(e)
		}
	}
	write("fail2ban.conf", string(config))
	write("fail2ban.local", "[Definition]\nlogtarget = "+filepath.Join(dir, "server.log")+"\ndbfile = "+filepath.Join(dir, "server.sqlite3")+"\n")
	write("auth.log", "")
	jail := func(ports string) {
		write("jail.conf", "[DEFAULT]\nenabled = false\nbackend = polling\n[sshd]\nenabled = true\nfilter = sshd\nlogpath = "+filepath.Join(dir, "auth.log")+"\nbackend = polling\nport = "+ports+"\nbantime = 600\nfindtime = 600\nmaxretry = 5\naction = iptables-multiport[name=panel-m326-private, port=\""+ports+"\", protocol=tcp]\n")
	}
	jail("22,2200")
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/fail2ban-client" {
			return "", errors.New("private jail command escaped fixed client")
		}
		prefix := []string{"-c", dir, "-s", filepath.Join(dir, "server.sock"), "-p", filepath.Join(dir, "server.pid")}
		return RunInspectionCommand(ctx, name, append(prefix, args...)...)
	}
	s.Config.Run = run
	s.Config.Inspect = run
	ctx := context.Background()
	// Stop only this private socket. The host socket and systemd service are
	// never used; iptables actions are confined to the child's network namespace.
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, e := run(cleanup, "/usr/bin/fail2ban-client", "stop")
		if e != nil {
			t.Error("private daemon cleanup failed", e, out)
		}
	})
	if out, e := run(ctx, "/usr/bin/fail2ban-client", "-x", "start"); e != nil {
		t.Fatal("private daemon start", e, out)
	}
	if e := s.waitFail2ban(ctx); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{{"set", "sshd", "banip", "192.0.2.99"}, {"set", "sshd", "bantime", "-1"}, {"set", "sshd", "banip", "2001:db8::99"}, {"set", "sshd", "bantime", "600"}} {
		if out, e := run(ctx, "/usr/bin/fail2ban-client", args...); e != nil {
			t.Fatal(e, out)
		}
	}
	before, e := s.sshBanWitnesses(ctx)
	if e != nil || len(before) != 2 {
		t.Fatal("real timed and permanent ban witnesses unavailable", before, e)
	}
	for _, ports := range [][]int{{22, 2200, 2222}, {2222}, {22, 2200}} {
		jail(intrusionPortList(ports))
		if out, e := run(ctx, "/usr/bin/fail2ban-client", "-t"); e != nil {
			t.Fatal(e, out)
		}
		if out, e := run(ctx, "/usr/bin/fail2ban-client", "reload", "--restart", "sshd"); e != nil {
			t.Fatal(e, out)
		}
		if e := s.waitFail2ban(ctx); e != nil {
			t.Fatal(e)
		}
		if e := s.verifySSHJailPorts(ctx, ports); e != nil {
			t.Fatal("actual action ports differ", e)
		}
		if e := s.verifySSHBans(ctx, before); e != nil {
			t.Fatal("real jail reload lost existing bans", e)
		}
	}
	t.Log("private Fail2ban daemon changed old/union/new/old action ports with actual iptables; timed IPv4 and permanent IPv6 bans remained without re-banning; host namespace untouched")
}

func TestSSHBansNativePrivateJailPreservesBans(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SSH_FIREWALL") != "1" {
		t.Skip("explicit isolated Debian Fail2ban acceptance only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("private native jail requires root")
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/unshare", "--net", "--", executable, "-test.run=^TestSSHBansNativePrivateJailNamespaceHelper$", "-test.v", "-test.timeout=75s")
	cmd.Env = append(os.Environ(), "PANEL_SSH_F2B_NAMESPACE_HELPER=1", "PANEL_SSH_F2B_PARENT_NAMESPACE="+parent)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	} else {
		t.Log(strings.TrimSpace(string(out)))
	}
}
