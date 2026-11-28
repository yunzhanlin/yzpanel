//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

//go:embed testdata/m494-native-ticket-probe.py
var intrusionM494TicketProbe string

func TestOwnedM494Debian12CurrentTicketHandoff(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M494_NATIVE") != "debian12-private-current-ticket" {
		t.Skip("explicit new-machine actual-ticket component only")
	}
	const base = "/var/lib/panel-m493-qa/native-ticket-handoff-v1"
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || os.Geteuid() != 0 || host != "lima-panel-backend-m493-debian12" || string(boot) != "3ae4fe33-de61-4a02-8021-b042a1a88257\n" || os.Getenv("PANEL_OWNED_M494_BASE") != base {
		t.Fatal("exact private machine/boot/base required")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		value, e := os.Readlink("/proc/self/ns/" + ns)
		original := os.Getenv("PANEL_OWNED_M494_HOST_" + strings.ToUpper(ns))
		if e != nil || original == "" || original == value {
			t.Fatal("private original namespace missing", ns)
		}
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	pid, start := os.Getenv("PANEL_OWNED_M494_F2B_PID"), os.Getenv("PANEL_OWNED_M494_F2B_START")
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
		t.Fatal("current actual kernel/bans", err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: p.ID, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	source, err := renderIntrusionTicketAction(g, raw)
	if err != nil {
		t.Fatal(err)
	}
	operation, _, err := s.intrusionBackendOperationRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer operation.Close()
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer anchor.Close()
	tickets, _, err := intrusionBackendOpenPrivate(anchor, intrusionBackendTicketDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tickets.Close()
	moduleRoot, created, err := intrusionBackendOpenPrivate(tickets, intrusionBackendOperationName(g), true)
	if err != nil || !created {
		t.Fatal("new private module directory", err)
	}
	defer moduleRoot.Close()
	if err = intrusionBackendExclusiveWrite(moduleRoot, "ticket-action.py", source); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "ticket-action.py")
	call := func(phase string) []byte {
		t.Helper()
		result, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM494TicketProbe, pid, start, phase, module)
		if e != nil {
			t.Fatal("actual current-ticket component", phase, e, result)
		}
		if e = os.WriteFile(filepath.Join(base, "ticket-"+phase+"-"+core.ID()+".json"), []byte(result), 0600); e != nil {
			t.Fatal(e)
		}
		return []byte(result)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
		t.Fatal(err)
	}
	call("stage")
	if err = s.intrusionBackendIntentStore(lock, g, raw, "transfer"); err != nil {
		t.Fatal(err)
	}
	response := call("handoff")
	var got struct {
		Result struct {
			State     string   `json:"state"`
			Completed []string `json:"completed"`
		} `json:"result"`
	}
	if json.Unmarshal(response, &got) != nil || got.Result.State != "transferred" || len(got.Result.Completed) != 2 {
		t.Fatal("actual original handoff not complete", string(response))
	}
	if _, err = s.readIntrusionBackendPhase(ctx, lock, g, raw, "covered"); err != nil {
		t.Fatal("actual complete target coverage and original policies", err)
	}
	receipt, err := moduleRoot.ReadFile("ticket-handoff.json")
	if err != nil {
		t.Fatal(err)
	}
	call("handoff") // Same original request must only return the original result.
	call("read")
	again, err := moduleRoot.ReadFile("ticket-handoff.json")
	if err != nil || !bytes.Equal(receipt, again) {
		t.Fatal("original result changed or action re-dispatched", err)
	}
	proof := map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "module_SHA256": hardeningJournalDigest(source), "receipt_SHA256": hardeningJournalDigest(receipt), "actual_BanTicket_objects": true, "same_request_receipt_bytes_unchanged": true, "complete_covered_phase": true,
		"independent_recovery": false, "normal_product_controller": false, "private_PID_adapter": true, "normal_installed_acceptance": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil || os.WriteFile(filepath.Join(base, "native-go-result.json"), append(data, '\n'), 0600) != nil {
		t.Fatal("component proof", err)
	}
}
