//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

// This private executable has one explicitly declared PID adapter for the
// isolated daemon, not the host's systemd unit. All other reads/actuations are
// the actual fixed production commands. It is not installed/store acceptance.
func TestOwnedM484Debian12CoreWorker(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M484_NATIVE") != "debian12-core-worker" {
		t.Skip("explicit private Debian12 fixture required")
	}
	base := os.Getenv("PANEL_OWNED_M484_BASE")
	if base != "/var/lib/panel-m399-qa/m484-native-core-v4" {
		t.Fatal("wrong private root")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root private fixture required")
	}
	host, _ := os.ReadFile("/etc/hostname")
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if strings.TrimSpace(string(host)) != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" {
		t.Fatal("wrong verified QA machine/boot")
	}
	for _, name := range []string{"net", "pid", "mnt"} {
		original, err := strconv.ParseUint(os.Getenv("PANEL_OWNED_M484_HOST_"+strings.ToUpper(name)), 10, 64)
		info, e := os.Stat("/proc/self/ns/" + name)
		if err != nil || e != nil || original == 0 || info.Sys().(*syscall.Stat_t).Ino == original {
			t.Fatal("host namespace forbidden", name)
		}
	}
	pid := os.Getenv("PANEL_OWNED_M484_F2B_PID")
	start := os.Getenv("PANEL_OWNED_M484_F2B_START")
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		t.Fatal("missing daemon lifetime")
	}
	identity := func() error {
		raw, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			return err
		}
		text := string(raw)
		at := strings.LastIndex(text, ") ")
		if at < 0 {
			return errors.New("invalid private PID stat")
		}
		fields := strings.Fields(text[at+2:])
		if len(fields) < 20 || fields[0] == "Z" || fields[19] != start {
			return errors.New("private daemon lifetime changed")
		}
		return nil
	}
	var s *Service
	scalarCalls := 0
	allowed := map[string]bool{"/usr/sbin/sshd -T": true, "/usr/bin/ss -H -ltnp": true, "/usr/sbin/nft -j list table inet f2b-table": true, "/usr/sbin/nft -j list tables": true}
	run := func(ctx context.Context, program string, args ...string) (string, error) {
		if err := identity(); err != nil {
			return "", err
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded native command")
		}
		if program == "/usr/bin/systemctl" && slices.Equal(args, []string{"show", "fail2ban.service", "--property=MainPID,ActiveState"}) {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		batch := program == "/usr/bin/python3" && slices.Equal(args, []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript, pid})
		dump := program == "/usr/bin/python3" && slices.Equal(args, []string{"-I", "-B", "-c", intrusionConfigurationDumpScript})
		candidate := program == "/usr/bin/python3" && len(args) == 6 && slices.Equal(args[:5], []string{"-I", "-B", "-c", intrusionConfigurationDumpScript, "--owned-removal-candidate"}) && filepath.Dir(args[5]) == filepath.Join(base, "security", intrusionRemovalCacheName) && intrusionRemovalCopyName.MatchString(filepath.Base(args[5]))
		scalar := false
		if program == "/usr/bin/python3" && len(args) == 10 && args[3] == intrusionScalarMutationScript {
			p, _, err := s.intrusionJournalPending()
			if err != nil {
				return "", err
			}
			id, _ := intrusionOriginalJob(ctx)
			if id != p.ID {
				t.Fatal("actuator not bound to current original job")
			}
			change := intrusionScalarChange{Key: args[5], From: args[7], To: args[8]}
			expected, err := intrusionScalarMutationArgs(p.ProcessBefore, p.ProcessStartBefore, p.BeforePolicy.Action, change)
			scalar = err == nil && slices.Equal(args, expected) && slices.Contains([]string{"maxretry", "findtime", "bantime"}, change.Key)
			if scalar {
				scalarCalls++
			}
		}
		if !allowed[program+" "+strings.Join(args, " ")] && !batch && !dump && !candidate && !scalar {
			t.Fatal("unexpected native command", program)
		}
		return RunCommand(ctx, program, args...)
	}
	s = New(Config{SystemRoot: "/", StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf"), SecurityDir: filepath.Join(base, "security"), Run: run, RunInput: func(context.Context, []byte, string, ...string) (string, error) {
		t.Fatal("same-port lifecycle cannot write nft through Root")
		return "", errors.New("unexpected nft mutation")
	}})

	ctx, cancel := context.WithTimeout(context.Background(), 270*time.Second)
	defer cancel()
	listener, e := net.Listen("unix", filepath.Join(base, "root.sock"))
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	mux := http.NewServeMux()
	s.intrusionMutationRoutes(mux)
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	defer server.Close()
	store, e := core.OpenStore(filepath.Join(base, "core.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.DB.Close()
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		core.RunWorker(ctx, store, core.NewExecutorClient(filepath.Join(base, "root.sock")))
	}()
	defer func() {
		cancel()
		select {
		case <-workerDone:
		case <-time.After(3 * time.Second):
			t.Error("core worker did not stop")
		}
	}()
	proof := map[string]any{"passed": false, "normal_installed_or_signed_store_acceptance": false, "actual_Core_SQLite_queue_worker_and_Root_Unix_HTTP": true, "declared_private_unit_PID_adapter": true}
	operations := []map[string]any{}
	for _, op := range []struct {
		action   string
		settings map[string]any
	}{
		{"install", map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 10}},
		{"configure", map[string]any{"max_retry": 6, "find_time_minutes": 12, "ban_time_minutes": 11}},
		{"uninstall", map[string]any{}},
	} {
		key := "m484-" + op.action
		id, e := store.QueueSoftwareAction("intrusion-prevention", op.action, op.settings, key, "owned-m484")
		if e != nil {
			t.Fatal(e)
		}
		if again, e := store.QueueSoftwareAction("intrusion-prevention", op.action, op.settings, key, "owned-m484"); e != nil || again != id {
			t.Fatal("queue idempotency changed", e)
		}
		deadline := time.Now().Add(95 * time.Second)
		for {
			var state, detail string
			if e := store.DB.QueryRow("SELECT state,error FROM runtime_jobs WHERE id=?", id).Scan(&state, &detail); e != nil {
				t.Fatal(e)
			}
			if state == "succeeded" {
				break
			}
			if state != "queued" && state != "running" {
				t.Fatal("actual Core worker", op.action, state, detail)
			}
			if time.Now().After(deadline) {
				t.Fatal("original queue observation deadline; do not resubmit", id)
			}
			time.Sleep(100 * time.Millisecond)
		}
		inventory, e := s.intrusionJournalInventoryRead()
		if e != nil {
			t.Fatal(e)
		}
		record, ok := inventory.Records[id]
		if !ok || record.State != "committed" || record.Plan.ID != id || record.Plan.Action != op.action {
			t.Fatal("Core job not bound to actual Root terminal")
		}
		live, e := s.readIntrusionMutationRuntime(ctx)
		if e != nil || live.Process != pid || live.ProcessStart != start || len(live.Bans) != 1 || live.Bans[0].String() != "127.0.0.3" {
			t.Fatal("live ban/daemon changed", e)
		}
		operations = append(operations, map[string]any{"action": op.action, "job_id": id, "Root_plan_sha256": record.PlanSHA256, "state": "succeeded", "Root_state": record.State})
	}
	var count int
	if e := store.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&count); e != nil || count != 3 {
		t.Fatal("unexpected Core queue rows", count, e)
	}
	proof["passed"] = true
	proof["operations"] = operations
	proof["scalar_calls"] = scalarCalls
	raw, e := json.MarshalIndent(proof, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(base, "native-go-result.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
