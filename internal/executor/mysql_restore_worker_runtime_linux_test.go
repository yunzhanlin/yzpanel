//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Scalar values use the actual systemd252 serialization observed in M447's
// independent sandbox probe. Canonical program/path/ID substitutions are only
// parser fixtures; they are not an installed worker or native restore proof.
func wholeRecoveryPropertiesFixture(c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, server string) map[string]string {
	p := map[string]string{}
	raw := `LoadState=loaded
ActiveState=inactive
MainPID=0
ControlPID=0
Job=
ControlGroup=
Transient=yes
Type=exec
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
PrivateNetwork=no
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictSUIDSGID=no
LockPersonality=yes
RestrictNamespaces=yes
MemoryHigh=201326592
MemoryMax=268435456
MemorySwapMax=0
TasksMax=64
CPUQuotaPerSecUSec=1s
IOWeight=10
RuntimeMaxUSec=20min
TimeoutStartUSec=30s
TimeoutStopUSec=15s
Restart=no
KillMode=control-group
CapabilityBoundingSet=cap_chown cap_dac_override cap_fowner cap_setgid cap_setuid cap_sys_ptrace
AmbientCapabilities=
DropInPaths=
ReadOnlyPaths=/etc/panel/mysql /opt/panel /var/lib/panel-executor /var/backups/panel/mysql
NoExecPaths=/var/lib/panel-executor /var/backups/panel/mysql /etc/panel/mysql
InaccessiblePaths=-/var/lib/panel -/var/lib/panel-tasks -/var/lib/panel-waf -/etc/nginx -/etc/ssh -/etc/fail2ban -/srv/panel
RestrictAddressFamilies=AF_INET AF_UNIX
IPAddressAllow=127.0.0.1/32
IPAddressDeny=0.0.0.0/0 ::/0`
	for _, line := range strings.Split(raw, "\n") {
		k, v, _ := strings.Cut(line, "=")
		p[k] = v
	}
	p["Description"] = "panel mysql restore recovery " + mysqlWholeRecoveryWorkInput(c, a)
	p["DropInPaths"] = mysqlWholeRecoveryNamespacePolicyPath
	p["ReadWritePaths"] = strings.Join(mysqlWholeRecoveryWritablePaths(server), " ")
	p["NoExecPaths"] = strings.Join(mysqlWholeRecoveryNoExecPaths(server), " ")
	p["ExecStart"] = "{ path=" + c.Program + " ; argv[]=" + c.Program + " --mysql-restore-recovery-worker " + c.JobID + ":" + a.ID + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	return p
}

func wholeRecoveryControllerFixture(t *testing.T) (mysqlJob, string, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) {
	t.Helper()
	_, j, base := wholeWorkFixture(t)
	if _, e := startMySQLWholeRecoveryWorkerAt(t.Context(), base, j, wholeWorkRequest(j, ""), func(context.Context) error { return nil }, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error { return nil }); e != nil {
		t.Fatal(e)
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e != nil {
		t.Fatal(e)
	}
	return j, base, c, c.Attempts[0]
}

func TestMySQLWholeRecoverySystemdPropertiesAndQuiescence(t *testing.T) {
	j, _, c, a := wholeRecoveryControllerFixture(t)
	p := wholeRecoveryPropertiesFixture(c, a, j.Operation.Server.ID)
	check := func(p map[string]string, empty bool, err error) (mysqlWholeRecoveryWorkerView, error) {
		return mysqlWholeRecoveryViewFromProperties(p, c, a, j.Operation.Server.ID, func() (bool, error) { return empty, err })
	}
	if v, e := check(p, true, nil); e != nil || !v.Stopped || v.Active || v.Missing {
		t.Fatal("verified stopped unit rejected", v, e)
	}
	for _, state := range []string{"active", "activating", "deactivating", "reloading"} {
		t.Run(state, func(t *testing.T) {
			x := maps.Clone(p)
			x["ActiveState"] = state
			if v, e := check(x, false, errors.New("not stopped")); e != nil || !v.Active || v.Stopped {
				t.Fatal("active unit called stopped", v, e)
			}
		})
	}
	for _, change := range []map[string]string{{"MainPID": "123"}, {"ControlPID": "123"}, {"Job": "97 /org/freedesktop/systemd1/job/97"}} {
		x := maps.Clone(p)
		maps.Copy(x, change)
		if v, e := check(x, true, nil); e != nil || !v.Active {
			t.Fatal("pending manager job or remaining PID was called stopped", v, e)
		}
	}
	if v, e := check(p, false, nil); e != nil || !v.Active {
		t.Fatal("descendant process was called stopped", v, e)
	}
	if _, e := check(p, false, errors.New("cgroup unreadable")); e == nil {
		t.Fatal("unknown cgroup was called stopped")
	}
	missing := map[string]string{"LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0", "ControlPID": "0", "Job": "", "ControlGroup": ""}
	if v, e := check(missing, true, nil); e != nil || !v.Missing || !v.Stopped {
		t.Fatal(v, e)
	}
	if _, e := check(missing, false, nil); e == nil {
		t.Fatal("missing unit adopted a populated cgroup")
	}
	missing["Job"] = "9 /job/9"
	if _, e := check(missing, true, nil); e == nil {
		t.Fatal("missing unit accepted an inconsistent job")
	}
}

func TestMySQLWholeRecoverySandboxChangesFailClosed(t *testing.T) {
	j, _, c, a := wholeRecoveryControllerFixture(t)
	p := wholeRecoveryPropertiesFixture(c, a, j.Operation.Server.ID)
	for k := range p {
		if k == "ExecStart" || k == "Description" || k == "LoadState" || k == "ActiveState" || k == "MainPID" || k == "ControlPID" || k == "Job" || k == "ControlGroup" {
			continue
		}
		t.Run("missing_"+k, func(t *testing.T) {
			x := maps.Clone(p)
			delete(x, k)
			if _, e := mysqlWholeRecoveryViewFromProperties(x, c, a, j.Operation.Server.ID, func() (bool, error) { return true, nil }); e == nil {
				t.Fatal("required sandbox property missing", k)
			}
		})
	}
	for k, change := range map[string]string{
		"DropInPaths": p["DropInPaths"] + " /etc/systemd/system/service.d/foreign.conf", "RestrictNamespaces": "no",
		"ReadWritePaths": p["ReadWritePaths"] + " /etc", "ReadOnlyPaths": "/opt/panel", "NoExecPaths": "",
		"CapabilityBoundingSet": p["CapabilityBoundingSet"] + " cap_sys_admin", "AmbientCapabilities": "cap_setuid",
		"IPAddressAllow": "127.0.0.0/8", "IPAddressDeny": "0.0.0.0/0", "RestrictAddressFamilies": "AF_INET AF_UNIX AF_INET6",
		"MemoryMax": "infinity", "MemorySwapMax": "4096", "PrivateNetwork": "yes", "Restart": "on-failure",
		"Description": "other attempt", "ExecStart": strings.Replace(p["ExecStart"], a.ID, core.ID(), 1),
		"ControlGroup": "/system.slice/other.service", "ActiveState": "unknown", "MainPID": "-1", "ControlPID": "00",
	} {
		t.Run("changed_"+k, func(t *testing.T) {
			x := maps.Clone(p)
			x[k] = change
			if _, e := mysqlWholeRecoveryViewFromProperties(x, c, a, j.Operation.Server.ID, func() (bool, error) { return true, nil }); e == nil {
				t.Fatal("changed authority accepted", k)
			}
		})
	}
	if !mysqlWholeRecoverySameSet("AF_INET AF_UNIX", "AF_UNIX AF_INET") || mysqlWholeRecoverySameSet("AF_UNIX AF_UNIX", "AF_UNIX AF_INET") || mysqlWholeRecoverySameSet("a b", "a a") {
		t.Fatal("canonical list comparison accepted duplicated/extra authority")
	}
}

func TestMySQLWholeRecoveryRepeatedRequestDuringWorkerLock(t *testing.T) {
	j, base, c, a := wholeRecoveryControllerFixture(t)
	lock, e := mysqlWholeRecoveryControllerLockAt(base, j.Operation.JobID)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	path := filepath.Join(base, j.Operation.JobID+".controller.json")
	before, _ := os.ReadFile(path)
	observe := func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
		return mysqlWholeRecoveryWorkerView{Active: true}, nil
	}
	for _, req := range []MySQLWholeRecoveryRequest{a.Request, wholeWorkRequest(j, "")} {
		s, found, e := existingMySQLWholeRecoveryRequestAt(t.Context(), base, j, req, observe)
		if e != nil || !found || s.State != "running" || s.WorkerID != a.ID || s.LatestWorkerID != a.ID {
			t.Fatal("repeated request took locked mutation path", s, found, e)
		}
	}
	bad := a.Request
	bad.AfterWorker = a.ID
	if _, found, e := existingMySQLWholeRecoveryRequestAt(t.Context(), base, j, bad, observe); !found || e == nil {
		t.Fatal("same request ID accepted changed intent")
	}
	resume := wholeWorkRequest(j, a.ID)
	if _, found, e := existingMySQLWholeRecoveryRequestAt(t.Context(), base, j, resume, observe); found || e != nil {
		t.Fatal("explicit new request fabricated a completed handoff", found, e)
	}
	after, _ := os.ReadFile(path)
	if !reflect.DeepEqual(before, after) || len(c.Attempts) != 1 {
		t.Fatal("observation changed original history")
	}
}

func TestMySQLWholeRecoveryFixedScopeAndIdentity(t *testing.T) {
	j, _, c, a := wholeRecoveryControllerFixture(t)
	unit := mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID)
	job, worker, ok := parseMySQLWholeRecoveryWorkerUnit(unit)
	if !ok || job != c.JobID || worker != a.ID {
		t.Fatal("fixed recovery unit rejected")
	}
	for _, bad := range []string{unit + "x", "../" + unit, strings.Replace(unit, a.ID, "not-an-id", 1), "panel-mysql-rehearsal-" + a.ID + ".service"} {
		if _, _, ok := parseMySQLWholeRecoveryWorkerUnit(bad); ok {
			t.Fatal("foreign unit accepted", bad)
		}
	}
	if _, e := mysqlWholeRecoveryWorkerProperties("../other"); e == nil {
		t.Fatal("request supplied a writable path")
	}
	props, e := mysqlWholeRecoveryWorkerProperties(j.Operation.Server.ID)
	if e != nil || !strings.Contains(strings.Join(props, "\n"), "ReadWritePaths="+strings.Join(mysqlWholeRecoveryWritablePaths(j.Operation.Server.ID), " ")) {
		t.Fatal("fixed scope not generated", e)
	}
	noexec := " " + strings.Join(mysqlWholeRecoveryNoExecPaths(j.Operation.Server.ID), " ") + " "
	for _, path := range mysqlWholeRecoveryWritablePaths(j.Operation.Server.ID) {
		if !strings.HasSuffix(path, ".lock") && !strings.Contains(noexec, " "+path+" ") {
			t.Fatal("nested writable mount lacks its own NOEXEC", path)
		}
	}
	for _, bad := range []string{"", "../job:worker", c.JobID + ":" + a.ID + ":extra"} {
		if e := RunMySQLWholeRecoveryWorker(t.Context(), bad); e == nil {
			t.Fatal("worker accepted a path or extra identity")
		}
	}
	if _, e := requireMySQLWholeRecoveryWorker(t.Context(), mysqlJob{}, c, a); e == nil {
		t.Fatal("unbound worker accepted")
	}
}

// The explicit environment is a private test expectation, never a production
// bypass. The normal worker always requires this fixed kernel-network proof.
func TestMySQLWholeRecoveryActualNetworkFilterProbe(t *testing.T) {
	e := verifyMySQLWholeRecoveryNetwork(t.Context())
	if os.Getenv("PANEL_M447_EXPECT_BOUND_FILTER") == "1" {
		if e != nil {
			t.Fatal("actual limited source QA unit did not enforce the filter", e)
		}
	} else if e == nil || !strings.Contains(e.Error(), "IP过滤未生效") {
		t.Fatal("unconfined source QA parent was mistaken for a filtered worker", e)
	}
}
