//go:build linux

package executor

import (
	"encoding/json"
	"os"
	"reflect"
	"runtime/pprof"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOwnedM532GuardStructuralProfile(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M532_GUARD_PROFILE") != "debian12-fixed-original-guard-static-profile" {
		t.Skip("fixed private structural profile only")
	}
	const q = "/var/lib/panel-m511-qa/m532-profile-v1"
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, ee := os.Executable()
	machine, me := os.ReadFile("/etc/machine-id")
	if he != nil || be != nil || ee != nil || me != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != q+"/executor.test" || os.Geteuid() != 0 || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" {
		t.Fatal("fixed profile machine/boot/program")
	}
	const original = "/var/lib/panel-m511-qa/m532-native-v1"
	proof, e := os.ReadFile(original + "/prepared.json")
	if e != nil {
		t.Fatal(e)
	}
	var prepared struct {
		ID, Attempt string
		GuardSHA256 string `json:"guard_sha256"`
	}
	if json.Unmarshal(proof, &prepared) != nil || prepared.ID != "56565656565656565656565656565656" || prepared.Attempt != "4ed4775e4908b3fa1ce5faedcc977816" {
		t.Fatal("only the original immutable guard")
	}
	raw, e := os.ReadFile(original + "/security/intrusion.pending.json")
	if e != nil || hardeningJournalDigest(raw) != prepared.GuardSHA256 {
		t.Fatal("original guard bytes", e)
	}
	want, e := intrusionBackendGuardDecodeUncached(raw)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(q+"/structural.cpu", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = pprof.StartCPUProfile(f); e != nil {
		f.Close()
		t.Fatal(e)
	}
	defer func() { pprof.StopCPUProfile(); f.Close() }()
	cpu := func() int64 {
		var u unix.Rusage
		if e := unix.Getrusage(unix.RUSAGE_SELF, &u); e != nil {
			t.Fatal(e)
		}
		return u.Utime.Sec*1e9 + u.Utime.Usec*1000 + u.Stime.Sec*1e9 + u.Stime.Usec*1000
	}
	const count = 16
	start, c := time.Now(), cpu()
	var cold intrusionBackendGuard
	for i := 0; i < count; i++ {
		cold, e = intrusionBackendGuardDecodeUncached(raw)
		if e != nil {
			t.Fatal(e)
		}
	}
	coldWall, coldCPU := time.Since(start).Nanoseconds(), cpu()-c
	var cache intrusionBackendGuardShapeCache
	if _, e = cache.decode(raw); e != nil {
		t.Fatal(e)
	}
	start, c = time.Now(), cpu()
	var warm intrusionBackendGuard
	for i := 0; i < count; i++ {
		warm, e = cache.decode(raw)
		if e != nil {
			t.Fatal(e)
		}
	}
	warmWall, warmCPU := time.Since(start).Nanoseconds(), cpu()-c
	if !reflect.DeepEqual(want, cold) || !reflect.DeepEqual(want, warm) {
		t.Fatal("structural results changed")
	}
	root, e := os.OpenRoot(q)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	out, e := intrusionBackendGuardEncode(map[string]any{"passed": true, "count_per_mode": count, "original_guard_SHA256": prepared.GuardSHA256, "input_bytes": len(raw), "uncached_wall_ns": coldWall, "uncached_CPU_ns": coldCPU, "cached_wall_ns": warmWall, "cached_CPU_ns": warmCPU, "fresh_results_equal": true, "no_runtime_or_native_admission_performed": true, "not_full_recovery_qualification": true})
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(root, "profile-result.json", out); e != nil {
		t.Fatal(e)
	}
}
