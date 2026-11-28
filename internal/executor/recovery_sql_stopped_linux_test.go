//go:build linux

package executor

import (
	"context"
	"golang.org/x/sys/unix"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRecoveryStoppedSQLPhysicalProofReadOnlyAndRejectsDrift(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("offline SQL proof root fixture")
	}
	for _, kind := range []string{"unchanged", "bytes", "inode", "directory-inode", "symlink", "hardlink", "permissions", "owner", "fifo", "added", "removed"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "data")
			if e := os.Mkdir(path, 0700); e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(path, "mysql.ibd")
			if e := os.WriteFile(p, []byte("verified SQL and grant pages"), 0600); e != nil {
				t.Fatal(e)
			}
			before, e := recoverySQLTreeProof(context.Background(), path, 0, 0)
			if e != nil {
				t.Fatal(e)
			}
			st, _ := os.Stat(p)
			var initial unix.Stat_t
			if e = unix.Lstat(p, &initial); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "bytes":
				os.WriteFile(p, []byte("modified SQL and grant pages"), 0600)
			case "inode":
				b, _ := os.ReadFile(p)
				// Keep the old inode allocated: unlink/recreate may legitimately
				// reuse the same inode within one filesystem clock tick.
				if e = os.Rename(p, filepath.Join(base, "original-held")); e != nil {
					t.Fatal(e)
				}
				os.WriteFile(p, b, 0600)
			case "directory-inode":
				os.Rename(path, path+"-original")
				os.Mkdir(path, 0700)
				os.WriteFile(p, []byte("verified SQL and grant pages"), 0600)
			case "symlink":
				os.Remove(p)
				os.Symlink("/etc/passwd", p)
			case "hardlink":
				os.Link(p, filepath.Join(path, "alias.ibd"))
			case "permissions":
				os.Chmod(p, 0666)
			case "owner":
				os.Chown(p, 65534, 65534)
			case "fifo":
				os.Remove(p)
				unix.Mkfifo(p, 0600)
			case "added":
				os.WriteFile(filepath.Join(path, "foreign.ibd"), []byte("foreign"), 0600)
			case "removed":
				os.Remove(p)
			}
			after, e := recoverySQLTreeProof(context.Background(), path, 0, 0)
			if kind == "unchanged" {
				now, _ := os.Stat(p)
				var final unix.Stat_t
				if e != nil || unix.Lstat(p, &final) != nil || !reflect.DeepEqual(before, after) || !os.SameFile(st, now) || initial.Ctim != final.Ctim || initial.Mtim != final.Mtim {
					t.Fatal("read-only proof changed material", e)
				}
			} else if e == nil && reflect.DeepEqual(before, after) {
				t.Fatal("changed offline data accepted")
			}
		})
	}
}

func TestRecoveryStoppedSQLIntentKeepsStartupIndependent(t *testing.T) {
	unit := mysqlUnit(strings.Repeat("a", 32))
	for _, tc := range []struct {
		startup, active string
		stopped         bool
	}{{"enabled", "inactive", true}, {"disabled", "active", false}, {"enabled-runtime", "inactive", true}, {"masked", "inactive", true}, {"enabled", "active", false}} {
		v := verifiedSystemBundle{}
		v.manifest.ServiceState = &systemServiceCapture{Services: []systemServiceState{{systemServiceSpec: systemServiceSpec{Unit: unit}, Present: true, Startup: tc.startup, ActiveState: tc.active}}}
		got, e := recoverySQLSourceStopped(v, unit, !tc.stopped)
		if e != nil || got != tc.stopped {
			t.Fatal("source startup and activity conflated", tc, e)
		}
	}
	v := verifiedSystemBundle{}
	v.manifest.ServiceState = &systemServiceCapture{}
	if _, e := recoverySQLSourceStopped(v, unit, false); e == nil {
		t.Fatal("missing authenticated intent accepted")
	}
	if got, e := recoverySQLSourceStopped(verifiedSystemBundle{}, unit, true); e != nil || !got {
		t.Fatal("legacy explicit stopped configuration lost", e)
	}
	p := recoveryMySQLPlan{Stopped: map[string]bool{strings.Repeat("a", 32): false}}
	if recoveryMySQLSourceStopped(p, core.DatabaseServer{ID: strings.Repeat("a", 32), Status: "stopped"}) {
		t.Fatal("authenticated active service overridden by stale configured status")
	}
}

func TestRecoveryStoppedSQLConfigProofAndNoImplicitStart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root configuration identity")
	}
	p := filepath.Join(t.TempDir(), "my.cnf")
	os.WriteFile(p, []byte("[mysqld]\nbind-address=127.0.0.1\n"), 0600)
	before, e := recoveryStoppedSQLConfigFile(p)
	if e != nil {
		t.Fatal(e)
	}
	after, e := recoveryStoppedSQLConfigFile(p)
	if e != nil || before != after {
		t.Fatal("configuration proof not stable", e)
	}
	os.WriteFile(p, []byte("[mysqld]\nbind-address=0.0.0.0\n"), 0600)
	after, e = recoveryStoppedSQLConfigFile(p)
	if e == nil && before == after {
		t.Fatal("changed configuration accepted")
	}
	if requireRecoverySQLStopped(context.Background(), "panel.service") == nil {
		t.Fatal("non SQL service admitted")
	}
	if e = verifyRecoverySQLStopped(context.Background(), mysqlUnit(core.ID()), "/not-present", "not-present", nil); e == nil {
		t.Fatal("missing physical evidence accepted")
	}
}

func TestRecoveryStoppedSQLActualServiceGuardDoesNotMutate(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M277_REAL_SQL_GUARD") != "1" {
		t.Skip("explicit private systemd SQL guard fixture")
	}
	id := core.ID()
	unit := mysqlUnit(id)
	path := "/etc/systemd/system/" + unit
	mask := "/run/systemd/system/" + unit
	if _, e := os.Lstat(mask); !os.IsNotExist(e) {
		t.Fatal("fixture mask already exists")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("fixture unit already exists")
	}
	if _, e := os.Lstat(mysqlConfig(id)); !os.IsNotExist(e) {
		t.Fatal("fixture database already exists")
	}
	raw := []byte("[Unit]\nDescription=Owned M277 stopped SQL guard fixture\n[Service]\nType=simple\nExecStart=/bin/sleep 90\nUMask=0077\n")
	if e := os.WriteFile(path, raw, 0644); e != nil {
		t.Fatal(e)
	}
	run := func(args ...string) string {
		t.Helper()
		out, e := exec.Command("/usr/bin/systemctl", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("owned unit operation: %v %s", e, out)
		}
		return strings.TrimSpace(string(out))
	}
	defer func() {
		if b, e := os.ReadFile(path); e == nil && string(b) == string(raw) {
			exec.Command("/usr/bin/systemctl", "stop", unit).Run()
			if link, e := os.Readlink(mask); e == nil && link == "/dev/null" {
				os.Remove(mask)
			}
			os.Remove(path)
			exec.Command("/usr/bin/systemctl", "daemon-reload").Run()
		}
	}()
	run("daemon-reload")
	run("start", unit)
	pid := run("show", unit, "-p", "MainPID", "--value")
	if pid == "0" {
		t.Fatal("owned fixture process not live")
	}
	if requireRecoverySQLStopped(context.Background(), unit) == nil {
		t.Fatal("active SQL unit admitted for offline verification")
	}
	if got := run("show", unit, "-p", "MainPID", "--value"); got != pid {
		t.Fatal("offline guard changed active process")
	}
	run("stop", unit)
	run("mask", "--runtime", unit)
	if e := requireRecoverySQLStopped(context.Background(), unit); e != nil {
		t.Fatal(e)
	}
	if got := run("show", unit, "-p", "MainPID", "--value"); got != "0" {
		t.Fatal("offline guard started SQL")
	}
}
