//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionStartupProtectedFixtureGuard(t *testing.T, g intrusionBackendGuard) intrusionBackendGuard {
	t.Helper()
	control := core.ID()
	g.Format = 2
	g.Protection = &intrusionStartupProtectionContract{1, "original-startup-native-protection-v1", control, "panel_startup_" + core.Hash(g.ID + ":" + g.Attempt + ":" + control)[:32], 123, 7, 1, 1 + intrusionStartupProtectionRecoveryNS}
	out, e := intrusionBackendGuardDerive(g)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestIntrusionStartupProtectedGuardVersionAndImmutableContract(t *testing.T) {
	_, g, old, _, _ := intrusionStartupGateFixture(t)
	if bytes.Contains(old, []byte("startup_protection")) {
		t.Fatal("old encoding changed")
	}
	g = intrusionStartupProtectedFixtureGuard(t, g)
	raw, e := intrusionBackendGuardEncode(g)
	if e != nil {
		t.Fatal(e)
	}
	got, e := intrusionBackendGuardDecode(raw)
	if e != nil || !reflect.DeepEqual(g, got) {
		t.Fatal("protected roundtrip", e)
	}
	for _, kind := range []string{"old-format", "missing", "no-startup", "format", "protocol", "control", "same-job", "table", "namespace", "generation-zero", "generation-wrap", "epoch", "deadline", "overflow", "unknown", "alias", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			b := bytes.Clone(raw)
			var x intrusionBackendGuard
			if json.Unmarshal(raw, &x) != nil {
				t.Fatal("fixture decode")
			}
			switch kind {
			case "old-format":
				x.Format = 1
			case "missing":
				x.Protection = nil
			case "no-startup":
				x.Startup = nil
			case "format":
				x.Protection.Format = 2
			case "protocol":
				x.Protection.Protocol = "read-only"
			case "control":
				x.Protection.Control = "guess"
			case "same-job":
				x.Protection.Control = x.ID
			case "table":
				x.Protection.Table = "administrator"
			case "namespace":
				x.Protection.NetNS = 0
			case "generation-zero":
				x.Protection.BeforeGeneration = 0
			case "generation-wrap":
				x.Protection.BeforeGeneration = ^uint32(0) - 1
			case "epoch":
				x.Protection.IssuedBoottimeNS = 0
			case "deadline":
				x.Protection.RecoveryDeadlineBoottimeNS++
			case "overflow":
				x.Protection.IssuedBoottimeNS = 1<<63 - 1
			}
			b, _ = intrusionBackendGuardEncode(x)
			switch kind {
			case "unknown":
				b = bytes.Replace(b, []byte(`"startup_protection": {`), []byte(`"startup_protection": {"unknown": true,`), 1)
			case "alias":
				b = bytes.Replace(b, []byte(`"startup_protection"`), []byte(`"Startup_protection"`), 1)
			case "duplicate":
				b = bytes.Replace(b, []byte(`"before_generation": 7`), []byte(`"before_generation": 7,"before_generation":7`), 1)
			}
			if _, e := intrusionBackendGuardDecode(b); e == nil {
				t.Fatal("changed contract accepted")
			}
		})
	}
}

func TestIntrusionStartupProtectedObserverProfileDoesNotExpandLegacy(t *testing.T) {
	for _, kind := range []string{"exact", "missing-native-cap", "extra-cap", "wrong-namespace", "missing-namespace", "legacy-with-native-cap", "legacy-with-new-field"} {
		t.Run(kind, func(t *testing.T) {
			_, s, legacy, _ := intrusionStartupFilesFixture(t)
			g := intrusionStartupProtectedFixtureGuard(t, legacy)
			a := intrusionBackendArm{ID: g.ID, Attempt: g.Attempt, Guard: g, Program: intrusionBackendProgram{Path: "/exact/program"}}
			p := intrusionBackendObserverServiceFixture(s, a)
			writable, e := s.intrusionStartupObserverWritablePaths(g)
			if e != nil {
				t.Fatal(e)
			}
			p["ReadWritePaths"] = strings.Join(writable, " ")
			p["CapabilityBoundingSet"] = "cap_dac_override cap_net_admin cap_sys_ptrace"
			p["SystemCallFilter"] = "~process_vm_writev ptrace"
			p["NetworkNamespacePath"] = "/proc/1/ns/net"
			switch kind {
			case "missing-native-cap":
				p["CapabilityBoundingSet"] = "cap_dac_override cap_sys_ptrace"
			case "extra-cap":
				p["CapabilityBoundingSet"] += " cap_sys_admin"
			case "wrong-namespace":
				p["NetworkNamespacePath"] = "/proc/self/ns/net"
			case "missing-namespace":
				delete(p, "NetworkNamespacePath")
			case "legacy-with-native-cap":
				a.Guard = legacy
				delete(p, "NetworkNamespacePath")
			case "legacy-with-new-field":
				a.Guard = legacy
				p["CapabilityBoundingSet"] = "cap_dac_override cap_sys_ptrace"
			}
			if e := s.intrusionBackendObserverServiceValidate(a, p, false); (e == nil) != (kind == "exact") {
				t.Fatal("wrong versioned permission admission", e)
			}
			if !strings.Contains(intrusionBackendObserverPropertiesFor(g), "NetworkNamespacePath") || strings.Contains(intrusionBackendObserverPropertiesFor(legacy), "NetworkNamespacePath") {
				t.Fatal("profile query expanded legacy")
			}
		})
	}
}

func TestIntrusionStartupProtectedMarkerBlocksClosureUpgradeAndOldRetraction(t *testing.T) {
	for _, kind := range []string{"directory", "partial", "empty", "fifo", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			_, s, g, _ := intrusionStartupFilesFixture(t)
			path := filepath.Join(s.Config.SecurityDir, intrusionStartupProtectionDirectory)
			var e error
			switch kind {
			case "directory":
				e = os.Mkdir(path, 0700)
			case "fifo":
				e = unix.Mkfifo(path, 0600)
			case "dangling":
				e = os.Symlink("absent", path)
			default:
				var b []byte
				if kind == "partial" {
					b = []byte("{")
				}
				e = os.WriteFile(path, b, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if s.intrusionStartupProtectionNeverPublished(g) {
				t.Fatal("unknown marker treated as absence")
			}
			if s.intrusionStartupFilesRequireClosed() == nil {
				t.Fatal("unknown protection closed")
			}
			// Upgrade barrier reads its fixed system anchor, so mirror the orphan at
			// that distinct fixture location rather than manufacturing a pending job.
			if s.intrusionStartupProtectionFileRetractionAdmission(context.Background(), g) == nil {
				t.Fatal("legacy retraction adopted new authority")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("closure check changed evidence")
			}
			systemPath := s.systemPath("/etc/panel/security-apps/" + intrusionStartupProtectionDirectory)
			if systemPath != path {
				if e = os.MkdirAll(filepath.Dir(systemPath), 0700); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(systemPath, 0700); e != nil {
					t.Fatal(e)
				}
			}
			before = intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if checkIntrusionUpgradeBarrier(context.Background(), s.Config.SystemRoot) == nil {
				t.Fatal("orphan native marker allowed program replacement")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("upgrade check changed evidence")
			}
		})
	}
}

func TestIntrusionStartupProtectedGateBindsDeclaredControl(t *testing.T) {
	_, g, _, current, spec := intrusionStartupGateFixture(t)
	g = intrusionStartupProtectedFixtureGuard(t, g)
	raw, _ := intrusionBackendGuardEncode(g)
	spec.GuardSHA256 = core.Hash(string(raw))
	spec.Control = g.Protection.Control
	spec.NetNS = g.Protection.NetNS
	if _, _, _, e := renderIntrusionStartupGate(g, raw, current, spec); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"control", "namespace", "guard"} {
		t.Run(kind, func(t *testing.T) {
			x := spec
			b := raw
			switch kind {
			case "control":
				x.Control = core.ID()
			case "namespace":
				x.NetNS++
			case "guard":
				b = append(bytes.Clone(raw), ' ')
			}
			if _, _, _, e := renderIntrusionStartupGate(g, b, current, x); e == nil {
				t.Fatal("gate detached from original declaration")
			}
		})
	}
}

func TestIntrusionStartupProtectedCannotUseLegacyBackendDispatch(t *testing.T) {
	s, g, _, _, _ := intrusionStartupGateFixture(t)
	g = intrusionStartupProtectedFixtureGuard(t, g)
	raw, _ := intrusionBackendGuardEncode(g)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if e := s.intrusionBackendIntentStore(nil, g, raw, "stage"); e == nil || !strings.Contains(e.Error(), "旧步骤派发") {
		t.Fatal("new guard adopted old backend dispatch", e)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("blocked old dispatch wrote evidence")
	}
}

func TestIntrusionStartupProtectedRepeatedCaptureDoesNotPollLease(t *testing.T) {
	// Deliberately no daemon/connection/native client or filesystem. A repeat
	// must fail before those can be polled, even with a partial saved capture.
	for _, snapshot := range [][]byte{nil, []byte("{"), []byte("original audit")} {
		l := &intrusionStartupLease{
			g:        intrusionBackendGuard{Format: 2, Protection: &intrusionStartupProtectionContract{}},
			expected: map[string][]byte{"snapshot.json": snapshot},
		}
		if _, e := l.ProtectOriginal(context.Background()); e == nil || !strings.Contains(e.Error(), "捕获已保存") {
			t.Fatal("repeated capture reached fresh permission or native work", e)
		}
	}
}
