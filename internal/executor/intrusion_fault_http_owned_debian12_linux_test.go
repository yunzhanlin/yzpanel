//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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
func TestOwnedM483Debian12FaultHTTP(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M483_NATIVE") != "debian12-fault-http" {
		t.Skip("explicit private Debian12 fixture required")
	}
	base := os.Getenv("PANEL_OWNED_M483_BASE")
	if base != "/var/lib/panel-m399-qa/m483-native-fault-v2" {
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
		original, err := strconv.ParseUint(os.Getenv("PANEL_OWNED_M483_HOST_"+strings.ToUpper(name)), 10, 64)
		info, e := os.Stat("/proc/self/ns/" + name)
		if err != nil || e != nil || original == 0 || info.Sys().(*syscall.Stat_t).Ino == original {
			t.Fatal("host namespace forbidden", name)
		}
	}
	pid := os.Getenv("PANEL_OWNED_M483_F2B_PID")
	start := os.Getenv("PANEL_OWNED_M483_F2B_START")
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
	phase := os.Getenv("PANEL_OWNED_M483_PHASE")
	if !slices.Contains([]string{"setup", "forward", "recover-lost", "reconcile"}, phase) {
		t.Fatal("unknown phase")
	}
	caller := os.Getenv("PANEL_OWNED_M483_JOB")
	if !core.ValidID(caller) {
		t.Fatal("missing private job")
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
			if id != caller || phase == "forward" && id != p.ID || phase != "forward" && id == p.ID {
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
		out, err := RunCommand(ctx, program, args...)
		if scalar && err == nil && phase == "forward" && scalarCalls == 1 {
			p, raw, e := s.intrusionJournalPending()
			if e != nil || p.ID != caller || args[5] != "maxretry" || args[7] != "5" || args[8] != "6" {
				t.Fatal("kill checkpoint not original first scalar", e)
			}
			v, _ := json.Marshal(map[string]any{"original_id": p.ID, "plan_sha256": hardeningJournalDigest(raw), "process_start": p.ProcessStartBefore, "actual_first_scalar_completed": true})
			if e := os.WriteFile(filepath.Join(base, "forward-first-scalar.json"), v, 0600); e != nil {
				t.Fatal(e)
			}
			// Private test checkpoint only, AFTER real SET+GET. The owned
			// Python parent must SIGKILL this exact producer, before this deadline.
			<-ctx.Done()
			return "", ctx.Err()
		}
		return out, err
	}
	s = New(Config{SystemRoot: "/", StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf"), SecurityDir: filepath.Join(base, "security"), Run: run, RunInput: func(context.Context, []byte, string, ...string) (string, error) {
		t.Fatal("same-port lifecycle cannot write nft through Root")
		return "", errors.New("unexpected nft mutation")
	}})

	write := func(name string, v any) {
		raw, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(filepath.Join(base, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if _, e = f.Write(raw); e != nil {
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			t.Fatal(e)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	mux := http.NewServeMux()
	s.intrusionMutationRoutes(mux)
	done := make(chan struct{}, 1)
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 95 * time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		want := "/v1/software/intrusion-prevention/recover"
		if phase == "setup" {
			want = "/v1/software/intrusion-prevention/update"
		}
		if phase == "forward" {
			want = "/v1/software/intrusion-prevention/configure"
		}
		if r.Method != "POST" || r.URL.Path != want {
			http.Error(w, "private fixed route", 400)
			return
		}
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, r)
		proof := map[string]any{"passed": false, "phase": phase, "http_code": recorder.Code, "response": recorder.Body.String(), "scalar_calls": scalarCalls, "declared_private_unit_PID_adapter": true, "normal_installed_acceptance": false}
		if recorder.Code == 200 && phase == "setup" {
			inventory, e := s.intrusionJournalInventoryRead()
			record, ok := inventory.Records[caller]
			if e != nil || !ok || record.State != "committed" || scalarCalls != 0 {
				t.Error("setup update not original committed", e)
			} else {
				proof["passed"] = true
				proof["setup_id"] = caller
			}
		}
		if recorder.Code == 200 && phase != "forward" && phase != "setup" {
			inventory, e := s.intrusionJournalInventoryRead()
			original := os.Getenv("PANEL_OWNED_M483_ORIGINAL")
			record, ok := inventory.Records[original]
			if e != nil || !ok || record.State != "rolled_back" || record.RecoveryJobID != caller || record.PlanSHA256 != os.Getenv("PANEL_OWNED_M483_PLAN_SHA") {
				t.Error("original recovery terminal missing", e)
			} else {
				live, e := s.readIntrusionMutationRuntime(ctx)
				if e != nil || live.Process != pid || live.ProcessStart != start || len(live.Bans) != 1 || live.Bans[0].String() != "127.0.0.3" || live.Settings["max_retry"] != 5 || live.Settings["find_time_minutes"] != 10 || live.Settings["ban_time_minutes"] != 10 {
					t.Error("recovery changed daemon/ban or failed limits", e)
				} else {
					proof["passed"] = true
				}
				proof["original_id"] = original
				proof["plan_sha256"] = record.PlanSHA256
				proof["recovery_job_id"] = record.RecoveryJobID
				proof["state"] = record.State
			}
		}
		write(phase+"-proof.json", proof)
		if phase == "recover-lost" {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
			} else {
				conn.Close()
			}
		} else {
			for k, vs := range recorder.Header() {
				w.Header()[k] = vs
			}
			w.WriteHeader(recorder.Code)
			w.Write(recorder.Body.Bytes())
		}
		done <- struct{}{}
	})
	write(phase+"-listen.json", map[string]any{"address": listener.Addr().String(), "pid": os.Getpid()})
	go server.Serve(listener)
	select {
	case <-done:
	case <-time.After(105 * time.Second):
		t.Fatal("private HTTP producer deadline")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	server.Shutdown(ctx)
	if phase == "forward" {
		t.Fatal("forward producer was not killed at real scalar checkpoint")
	}
}
