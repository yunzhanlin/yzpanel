//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIntrusionStartupObserverFixedPermissionSet(t *testing.T) {
	for _, kind := range []string{"exact", "reordered", "broader-systemd", "extra-parent", "duplicate", "optional-prefix", "missing-private-trash", "linked-trash", "missing-before-parent", "missing-proc-cap", "extra-cap", "missing-syscall-filter", "extra-denied-call", "whitelist-instead-of-denylist"} {
		t.Run(kind, func(t *testing.T) {
			_, s, g, _ := intrusionStartupFilesFixture(t)
			writable, err := s.intrusionStartupObserverWritablePaths(g)
			if err != nil || len(writable) != 3 {
				t.Fatal("fixed private paths", err, writable)
			}
			a := intrusionBackendArm{ID: g.ID, Attempt: g.Attempt, Guard: g, Program: intrusionBackendProgram{Path: "/exact/program"}}
			props := intrusionBackendObserverServiceFixture(s, a)
			props["ReadWritePaths"] = strings.Join(writable, " ")
			props["CapabilityBoundingSet"] = "cap_dac_override cap_sys_ptrace"
			props["SystemCallFilter"] = "~process_vm_writev ptrace"
			switch kind {
			case "reordered":
				slices.Reverse(writable)
				props["ReadWritePaths"] = strings.Join(writable, " ")
			case "broader-systemd":
				props["ReadWritePaths"] = strings.Replace(props["ReadWritePaths"], s.systemPath("/etc/systemd/system"), s.systemPath("/etc/systemd"), 1)
			case "extra-parent":
				props["ReadWritePaths"] += " /etc"
			case "duplicate":
				props["ReadWritePaths"] += " " + writable[0]
			case "optional-prefix":
				props["ReadWritePaths"] = "-" + props["ReadWritePaths"]
			case "missing-private-trash", "linked-trash":
				path := s.systemPath("/" + intrusionStartupTrash("service-dropin"))
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if kind == "linked-trash" {
					if err := os.Symlink("/etc", path); err != nil {
						t.Fatal(err)
					}
				}
			case "missing-before-parent":
				for i := range a.Guard.Startup.Before.Pins {
					if a.Guard.Startup.Before.Pins[i].Label == "etc/systemd/system/fail2ban.service.d/" {
						a.Guard.Startup.Before.Pins[i].Exists = false
					}
				}
			case "missing-proc-cap":
				props["CapabilityBoundingSet"] = "cap_dac_override"
			case "extra-cap":
				props["CapabilityBoundingSet"] += " cap_sys_admin"
			case "missing-syscall-filter":
				delete(props, "SystemCallFilter")
			case "extra-denied-call":
				props["SystemCallFilter"] += " mount"
			case "whitelist-instead-of-denylist":
				props["SystemCallFilter"] = "ptrace process_vm_writev"
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			err = s.intrusionBackendObserverServiceValidate(a, props, false)
			if (err == nil) != (kind == "exact" || kind == "reordered") {
				t.Fatal("wrong permission admission", err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("permission check repaired files")
			}
		})
	}
}

func TestIntrusionStartupObserverRequiresZeroOriginalDispatch(t *testing.T) {
	for _, kind := range []string{"exact", "missing-operation", "partial-guard", "intent", "unknown", "fifo", "changed-pending"} {
		t.Run(kind, func(t *testing.T) {
			c, s, g, raw := intrusionStartupFilesFixture(t)
			root, _, err := s.intrusionBackendOperationRoot(g, true)
			if err != nil {
				t.Fatal(err)
			}
			if err = intrusionBackendExclusiveWrite(root, "guard.json", raw); err != nil {
				t.Fatal(err)
			}
			root.Close()
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations, intrusionBackendOperationName(g))
			switch kind {
			case "missing-operation":
				if err := os.RemoveAll(base); err != nil {
					t.Fatal(err)
				}
			case "partial-guard":
				if err := os.WriteFile(filepath.Join(base, "guard.json"), []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			case "intent", "unknown":
				name := "unknown.json"
				if kind == "intent" {
					name = intrusionBackendIntentName(0)
				}
				if err := os.WriteFile(filepath.Join(base, name), []byte("retained"), 0600); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(filepath.Join(base, "extra"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-pending":
				if err := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			err = s.intrusionStartupNoBackendDispatch(c.lock, g, raw)
			if (err == nil) != (kind == "exact") {
				t.Fatal("wrong no-dispatch decision", err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("dispatch preflight changed evidence")
			}
		})
	}
}

func TestIntrusionStartupPreparationRefusesBeforeOriginalJobAndLock(t *testing.T) {
	s, lock, _, p, _ := intrusionBackendObserverFixture(t)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	for _, l := range []*os.File{nil, lock} {
		if _, err := s.prepareIntrusionStartupAt(context.Background(), l, p); err == nil {
			t.Fatal("missing original job accepted")
		}
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("failed original context wrote records")
	}
}
