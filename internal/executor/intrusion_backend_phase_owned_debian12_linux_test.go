//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Private two-family protocol producer only. It remains outside the resident
// binary and normal API. No production recovery/timer qualification is implied.
//
//go:embed testdata/m490-native-transition-probe.py
var intrusionM490PrivateTransition string

func TestOwnedM490Debian12BackendKernelPhases(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M490_NATIVE") != "debian12-private-phase-kernel" {
		t.Skip("explicit private native phase qualification only")
	}
	base := "/var/lib/panel-m399-qa/m490-native-phase-v1"
	if os.Getenv("PANEL_OWNED_M486_BASE") == "/var/lib/panel-m399-qa/m490-native-phase-v2" {
		base = "/var/lib/panel-m399-qa/m490-native-phase-v2"
	}
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || string(boot) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02\n" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("private original machine not bound")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) {
			t.Fatal("private namespace not bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M486_F2B_PID"), os.Getenv("PANEL_OWNED_M486_F2B_START")
	job := core.ID()
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, job), 85*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return run(ctx, name, args...)
	}
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	p, prepared, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := s.readIntrusionBackendKernel(ctx, lock, p, prepared)
	if err != nil || len(kernel.CurrentTiming.Bans) != 2 {
		t.Fatal("actual two-family pre-admission", err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: job, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal("actual private durable record", err)
	}
	values, err := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
	if err != nil {
		t.Fatal(err)
	}
	stock, _ := json.Marshal(values)
	proof := map[string]any{"passed": false, "original_internal_job": job, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "preparation_SHA256": hardeningJournalDigest(prepared), "normal_installed_acceptance": false, "private_systemctl_PID_adapter": true, "independent_recovery_timer": false, "IPv4_source": "five_real_SSH_failures", "IPv6_source": "explicit_private_QA_ban_not_SSH_journey"}
	checks := []string{}
	check := func(phase string) {
		t.Helper()
		if err := s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
			t.Fatal(err)
		}
		before, e := s.readIntrusionLiveBans(ctx, pid, start)
		if e != nil {
			t.Fatal(e)
		}
		ips := []netip.Addr{}
		for _, r := range before {
			ips = append(ips, r.Address)
		}
		read := func(name string, args ...string) []byte {
			t.Helper()
			v, e := s.Config.Inspect(ctx, name, args...)
			if e != nil {
				t.Fatal(name, e)
			}
			return []byte(v)
		}
		save4, save6 := read("/usr/sbin/iptables-save"), read("/usr/sbin/ip6tables-save")
		full, dir := read("/usr/sbin/nft", "-j", "list", "ruleset"), read("/usr/sbin/nft", "-j", "list", "tables")
		after, e := s.readIntrusionLiveBans(ctx, pid, start)
		if e != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("actual bans changed during private phase", e)
		}
		got, e := inspectIntrusionBackendPhaseKernel(g, save4, save6, full, dir, ips, phase)
		if e != nil {
			t.Fatal("actual phase not verified", phase, e)
		}
		if phase == "staged" {
			if len(got.TargetBans) != 0 {
				t.Fatal("fixture target not initially empty")
			}
			if _, e = inspectIntrusionBackendPhaseKernel(g, save4, save6, full, dir, ips, "covered"); e == nil {
				t.Fatal("uncovered target passed")
			}
		} else if len(got.TargetBans) != 2 {
			t.Fatal("target misses current family")
		}
		for name, data := range map[string][]byte{"save4": save4, "save6": save6, "nft": full, "tables": dir} {
			f, e := os.OpenFile(filepath.Join(base, "phase-"+phase+"-"+name+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			_, e = f.Write(data)
			closeErr := f.Close()
			if e != nil || closeErr != nil {
				t.Fatal(e, closeErr)
			}
		}
		checks = append(checks, phase)
	}
	for _, step := range []string{"stage", "transfer", "retire"} {
		if err = s.intrusionBackendIntentStore(lock, g, raw, step); err != nil {
			t.Fatal(err)
		}
		result, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM490PrivateTransition, pid, start, step, string(stock))
		if e != nil {
			t.Fatal("private protocol phase failed", step, e)
		}
		var w map[string]any
		if json.Unmarshal([]byte(result), &w) != nil || w["passed"] != true || w["same_live_ticket"] != true {
			t.Fatal("private original ticket not retained", step)
		}
		if err = os.WriteFile(filepath.Join(base, "transition-"+step+".json"), []byte(result), 0600); err != nil {
			t.Fatal(err)
		}
		phase := map[string]string{"stage": "staged", "transfer": "covered", "retire": "retired"}[step]
		check(phase)
	}
	// Persist ONLY the private QA factory image; this is not a normal product
	// CAS writer. The final ordinary runtime/dump is checked independently.
	if err = s.intrusionBackendIntentStore(lock, g, raw, "persist"); err != nil {
		t.Fatal(err)
	}
	factory := "/etc/fail2ban/jail.d/" + intrusionFactoryBaseName
	old, err := os.ReadFile(factory)
	if err != nil || !bytes.Equal(old, p.Observation.FactoryFile.Data) {
		t.Fatal("private factory changed", err)
	}
	if err = os.WriteFile(factory, p.TargetFactoryFile.Data, 0644); err != nil {
		t.Fatal(err)
	}
	check("persisted")
	live, err := s.readIntrusionMutationRuntime(ctx)
	if err != nil || len(live.Bans) != 2 {
		t.Fatal("actual final ordinary runtime", err)
	}
	if _, err = s.readIntrusionEffectiveConfiguration(ctx, live, live.Settings); err != nil {
		t.Fatal("actual persisted dump mismatch", err)
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}, Timeout: time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:2882")
	if err == nil {
		connection.Close()
		t.Fatal("private real SSH ban no longer rejects TCP")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("private TCP did not return the expected kernel REJECT", err)
	}
	proof["blocked_TCP_error"] = err.Error()
	again, record, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(raw, record) || !reflect.DeepEqual(again, g) {
		t.Fatal("original guard changed", err)
	}
	proof["passed"], proof["phases"], proof["guard_unchanged"], proof["actual_final_blocked_TCP"] = true, checks, true, true
	proof["native_protocol_component_only"], proof["normal_product_factory_CAS"] = true, false
	data, _ := json.MarshalIndent(proof, "", "  ")
	if err = os.WriteFile(filepath.Join(base, "native-go-result.json"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
