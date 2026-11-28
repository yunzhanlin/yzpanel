//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const intrusionM511ManagerQA = "/var/lib/panel-m511-qa/normal-manager-v1"
const intrusionM511ManagerBoot = "8915e589-210c-4954-b808-69cc79d4570a"

type intrusionM511ManagerEvidence struct {
	Format               int                            `json:"format"`
	Current              intrusionBackendObservation    `json:"current"`
	Manager              intrusionRejoinManagerIdentity `json:"manager"`
	NormalSystemdAndProc bool                           `json:"normal_systemd_and_proc"`
	NoCommandAdapter     bool                           `json:"no_command_adapter"`
	NoMutation           bool                           `json:"no_mutation"`
}

func intrusionM511NormalManager(t *testing.T) (*Service, context.Context) {
	t.Helper()
	if os.Getenv("PANEL_OWNED_M511_MANAGER") != "debian12-normal-systemd-default-reader" {
		t.Skip("fixed owned normal service QA")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM511ManagerQA, "executor.test") || os.Geteuid() != 0 {
		t.Fatal("fixed independent normal Debian12 host/program")
	}
	ns, n := os.Readlink("/proc/self/ns/net")
	hostns, h := os.Readlink("/proc/1/ns/net")
	if n != nil || h != nil || ns != hostns {
		t.Fatal("normal host namespace required")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM511ManagerQA, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return s, ctx
}

func intrusionM511ObserveActual(t *testing.T, s *Service, ctx context.Context) intrusionBackendObservation {
	t.Helper()
	current, e := s.observeIntrusionBackend(ctx)
	if e != nil {
		t.Fatal("normal complete runtime with real default commands", e)
	}
	if current.Legacy.Version != "1.0.2" || len(current.Timing.Bans) != 0 || !reflect.DeepEqual(current.SSHPorts, []int{22}) {
		t.Fatal("unexpected actual normal package fixture")
	}
	return current
}
func intrusionM511Save(t *testing.T, leaf string, v any) {
	t.Helper()
	r, e := os.OpenRoot(intrusionM511ManagerQA)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(r, leaf, append(b, '\n')); e != nil {
		t.Fatal(e)
	}
}
func TestOwnedM511NormalManagerFirst(t *testing.T) {
	s, ctx := intrusionM511NormalManager(t)
	current := intrusionM511ObserveActual(t, s, ctx)
	manager, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil {
		t.Fatal("normal fixed default systemd/proc reader", e)
	}
	again, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil || again != manager {
		t.Fatal("actual same incarnation unstable", e)
	}
	if manager.Unit != "fail2ban.service" || manager.ControlGroup != "/system.slice/fail2ban.service" || manager.InvocationID == strings.Repeat("0", 32) {
		t.Fatal(manager)
	}
	wrong := current
	wrong.Legacy.ProcessStart += "0"
	if _, e = s.readIntrusionRejoinManager(ctx, wrong); e == nil {
		t.Fatal("different start ticks accepted")
	}
	intrusionM511Save(t, "first-manager.json", intrusionM511ManagerEvidence{1, current, manager, true, true, true})
}
func TestOwnedM511NormalManagerNewIncarnation(t *testing.T) {
	s, ctx := intrusionM511NormalManager(t)
	raw, e := os.ReadFile(filepath.Join(intrusionM511ManagerQA, "first-manager.json"))
	var old intrusionM511ManagerEvidence
	if e != nil || len(raw) > 256<<10 || json.Unmarshal(raw, &old) != nil || old.Format != 1 || !old.NormalSystemdAndProc || !old.NoCommandAdapter || !old.NoMutation {
		t.Fatal("original normal identity proof", e)
	}
	current := intrusionM511ObserveActual(t, s, ctx)
	if current.Legacy.PID == old.Current.Legacy.PID && current.Legacy.ProcessStart == old.Current.Legacy.ProcessStart {
		t.Fatal("no actual new service lifetime")
	}
	if _, e = s.readIntrusionRejoinManager(ctx, old.Current); e == nil {
		t.Fatal("old process identity accepted as current")
	}
	manager, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil || manager.InvocationID == old.Manager.InvocationID {
		t.Fatal("new actual manager incarnation", e)
	}
	again, e := s.observeIntrusionBackend(ctx)
	if e != nil || !reflect.DeepEqual(again, current) {
		t.Fatal("normal full runtime changed during read", e)
	}
	intrusionM511Save(t, "new-manager.json", map[string]any{"format": 1, "current": current, "manager": manager, "old_manager": old.Manager, "old_identity_refused": true, "normal_systemd_and_proc": true, "no_command_adapter": true, "no_mutation": true, "no_product_recovery_or_job_commit": true, "full_P0_passed": false})
}
