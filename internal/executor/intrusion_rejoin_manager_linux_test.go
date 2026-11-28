//go:build linux

package executor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionRejoinManagerFixture() (intrusionBackendObservation, intrusionRejoinManagerIdentity, string) {
	current := intrusionBackendObservation{Legacy: intrusionLegacyActionObservation{PID: "4321", ProcessStart: "876543"}}
	v := intrusionRejoinManagerIdentity{"fail2ban.service", "4321", "876543", strings.Repeat("d", 32), "/system.slice/fail2ban.service"}
	raw := "Id=fail2ban.service\nMainPID=4321\nControlPID=0\nActiveState=active\nSubState=running\nInvocationID=" + v.InvocationID + "\nControlGroup=" + v.ControlGroup + "\n"
	return current, v, raw
}
func TestIntrusionRejoinManagerStrictIdentity(t *testing.T) {
	current, want, raw := intrusionRejoinManagerFixture()
	if got, e := intrusionRejoinManagerDecode(raw, current); e != nil || got != want {
		t.Fatal(got, e)
	}
	for _, kind := range []string{"unit", "pid", "controlpid", "inactive", "substate", "zero-invocation", "bad-invocation", "wrong-cgroup", "cgroup-parent", "cgroup-dotdot", "duplicate-empty", "missing", "extra", "trailing-empty"} {
		t.Run(kind, func(t *testing.T) {
			bad := raw
			switch kind {
			case "unit":
				bad = strings.Replace(bad, "Id=fail2ban.service", "Id=other.service", 1)
			case "pid":
				bad = strings.Replace(bad, "MainPID=4321", "MainPID=4322", 1)
			case "controlpid":
				bad = strings.Replace(bad, "ControlPID=0", "ControlPID=1", 1)
			case "inactive":
				bad = strings.Replace(bad, "ActiveState=active", "ActiveState=inactive", 1)
			case "substate":
				bad = strings.Replace(bad, "SubState=running", "SubState=exited", 1)
			case "zero-invocation":
				bad = strings.Replace(bad, want.InvocationID, strings.Repeat("0", 32), 1)
			case "bad-invocation":
				bad = strings.Replace(bad, want.InvocationID, "not-an-invocation", 1)
			case "wrong-cgroup":
				bad = strings.Replace(bad, want.ControlGroup, "/system.slice/other.service", 1)
			case "cgroup-parent":
				bad = strings.Replace(bad, want.ControlGroup, "/user@0.service/fail2ban.service", 1)
			case "cgroup-dotdot":
				bad = strings.Replace(bad, want.ControlGroup, "/system.slice/../fail2ban.service", 1)
			case "duplicate-empty":
				bad = "InvocationID=\n" + bad
			case "missing":
				bad = strings.Replace(bad, "ControlPID=0\n", "", 1)
			case "extra":
				bad += "Guess=active\n"
			case "trailing-empty":
				bad += "\n"
			}
			if _, e := intrusionRejoinManagerDecode(bad, current); e == nil {
				t.Fatal("partial/foreign manager accepted", kind)
			}
		})
	}
}

func TestIntrusionRejoinManagerPIDFDAndProcContainment(t *testing.T) {
	for _, kind := range []string{"current", "ticks", "cgroup", "manager-change", "namespace", "proc-link"} {
		t.Run(kind, func(t *testing.T) {
			cmd := exec.Command("/bin/sleep", "20")
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			pid := strconv.Itoa(cmd.Process.Pid)
			stat, e := os.ReadFile("/proc/" + pid + "/stat")
			if e != nil {
				t.Fatal(e)
			}
			p, e := parseProcStat(cmd.Process.Pid, string(stat), uint64(os.Getpagesize()))
			if e != nil {
				t.Fatal(e)
			}
			current := intrusionBackendObservation{Legacy: intrusionLegacyActionObservation{PID: pid, ProcessStart: strconv.FormatUint(p.StartTime, 10)}}
			root := t.TempDir()
			dir := filepath.Join(root, "proc", pid)
			if e = os.MkdirAll(filepath.Join(dir, "ns"), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dir, "stat"), stat, 0600); e != nil {
				t.Fatal(e)
			}
			group := "/system.slice/fail2ban.service"
			body := "0::" + group + "\n"
			if kind == "cgroup" {
				body = "0::/system.slice/other.service\n"
			}
			if e = os.WriteFile(filepath.Join(dir, "cgroup"), []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
			ns, e := os.Readlink("/proc/self/ns/net")
			if e != nil {
				t.Fatal(e)
			}
			if kind == "namespace" {
				ns = "net:[1]"
			}
			if e = os.Symlink(ns, filepath.Join(dir, "ns/net")); e != nil {
				t.Fatal(e)
			}
			if kind == "ticks" {
				current.Legacy.ProcessStart = strconv.FormatUint(p.StartTime+1, 10)
			}
			if kind == "proc-link" {
				os.Remove(filepath.Join(dir, "stat"))
				if e = os.Symlink("/proc/"+pid+"/stat", filepath.Join(dir, "stat")); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			invocation := core.ID()
			s := New(Config{SystemRoot: root, Inspect: func(_ context.Context, name string, args ...string) (string, error) {
				calls++
				if name != "/usr/bin/systemctl" || strings.Join(args, " ") != "show fail2ban.service "+intrusionRejoinManagerProperties {
					t.Fatal("not fixed systemd query", name, args)
				}
				id := invocation
				if kind == "manager-change" && calls > 1 {
					id = core.ID()
				}
				return "Id=fail2ban.service\nMainPID=" + pid + "\nControlPID=0\nActiveState=active\nSubState=running\nInvocationID=" + id + "\nControlGroup=" + group + "\n", nil
			}})
			v, e := s.readIntrusionRejoinManager(context.Background(), current)
			if (kind == "current") != (e == nil) {
				t.Fatal("real PIDFD plus constructed manager/proc fixture", kind, e)
			}
			if e == nil && (v.PID != pid || v.Start != current.Legacy.ProcessStart || calls != 2) {
				t.Fatal(v, calls)
			}
		})
	}
}
