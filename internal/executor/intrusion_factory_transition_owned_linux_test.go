//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

type intrusionOwnedFactoryInput struct {
	SystemRoot  string
	StateDir    string
	SecurityDir string
	Guard       []byte
}

func intrusionM637Owned(t *testing.T) {
	t.Helper()
	h, e := os.Hostname()
	b, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || h != "lima-panel-candidate-m554-debian12" || be != nil || strings.TrimSpace(string(b)) != os.Getenv("PANEL_OWNED_M637_BOOT") || os.Geteuid() != 0 {
		t.Fatal("wrong owned file-transition QA")
	}
}

// Only the test ELF recognizes this test entry. No production HTTP/CLI fault
// flag, caller-selected executable or pathname is added to the product.
func TestOwnedM637FactoryChild(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M637_CHILD") != "after-rename-private-original" {
		t.Skip("owned child only")
	}
	intrusionM637Owned(t)
	input := os.Getenv("PANEL_OWNED_M637_INPUT")
	if !strings.HasPrefix(input, "/tmp/TestOwnedM637FactoryRealKillAndExplicitRestore") || filepath.Base(input) != "factory-child.json" {
		t.Fatal("wrong private input")
	}
	raw, e := os.ReadFile(input)
	if e != nil || len(raw) > intrusionBackendArmBytes {
		t.Fatal(e)
	}
	var v intrusionOwnedFactoryInput
	if json.Unmarshal(raw, &v) != nil || !strings.HasPrefix(v.SystemRoot, "/tmp/") || !strings.HasPrefix(v.StateDir, "/tmp/") || !strings.HasPrefix(v.SecurityDir, "/tmp/") {
		t.Fatal("unbound private scope")
	}
	g, e := intrusionBackendGuardDecode(v.Guard)
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: v.SystemRoot, StateDir: v.StateDir, SecurityDir: v.SecurityDir, Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("file component dispatched native mutation")
		return "", nil
	}})
	lock := os.NewFile(3, filepath.Join(v.SecurityDir, intrusionMutationLockName))
	defer lock.Close()
	ready := os.NewFile(4, "private-ready")
	defer ready.Close()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	e = s.transitionIntrusionFactory(ctx, lock, g, v.Guard, "", func(_ context.Context, state, stage string) error {
		if state == "target" && stage == "" {
			if _, e := ready.Write([]byte("original-target-renamed\n")); e != nil {
				t.Fatal(e)
			}
			time.Sleep(time.Minute)
		}
		return nil
	})
	t.Fatal("parent did not kill original child at its post-rename boundary", e)
}

func TestOwnedM637FactoryRealKillAndExplicitRestore(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M637_KILL") != "private-file-only-original-child" {
		t.Skip("owned file death only")
	}
	intrusionM637Owned(t)
	s, lock, g, raw, path := intrusionFactoryTransitionFixture(t)
	evidence := "/var/lib/panel-m554-qa/m637-factory-transition/fault-evidence"
	if e := os.Mkdir(evidence, 0700); e != nil {
		t.Fatal("owned evidence already exists or cannot be created; do not replay", e)
	}
	save := func(name string, data []byte) {
		t.Helper()
		f, e := os.OpenFile(filepath.Join(evidence, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(data); e != nil {
			f.Close()
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			f.Close()
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	save("guard.json", raw)
	v, _ := json.Marshal(intrusionOwnedFactoryInput{s.Config.SystemRoot, s.Config.StateDir, s.Config.SecurityDir, raw})
	input := filepath.Join(t.TempDir(), "factory-child.json")
	if e := os.WriteFile(input, v, 0600); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	cmd := exec.Command(exe, "-test.v", "-test.run=^TestOwnedM637FactoryChild$")
	cmd.Env = append(os.Environ(), "PANEL_OWNED_M637_CHILD=after-rename-private-original", "PANEL_OWNED_M637_INPUT="+input)
	cmd.ExtraFiles = []*os.File{lock, w}
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	save("writer.json", []byte(fmt.Sprintf("{\"pid\":%d}\n", cmd.Process.Pid)))
	w.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	ready := make(chan string, 1)
	go func() { b, _ := io.ReadAll(io.LimitReader(r, 24)); ready <- string(b) }()
	select {
	case token := <-ready:
		if token != "original-target-renamed\n" {
			t.Fatal("original child failed before publication", token, logs.String())
		}
		save("writer.ready", []byte(token))
	case <-time.After(8 * time.Second):
		t.Fatal("original child boundary not observed", logs.String())
	}
	for _, name := range []string{"stat", "cmdline"} {
		data, e := os.ReadFile(fmt.Sprintf("/proc/%d/%s", cmd.Process.Pid, name))
		if e != nil {
			t.Fatal(e)
		}
		save("writer.proc."+name, data)
	}
	actual, e := os.Stat(fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid))
	expected, ee := os.Stat(exe)
	if e != nil || ee != nil || !os.SameFile(actual, expected) {
		t.Fatal("original child is not the original test executable", e, ee)
	}
	f, e := os.Open(exe)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.New()
	if _, e = io.Copy(sum, f); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Close()
	save("writer-exe.sha256", []byte(fmt.Sprintf("%x\n", sum.Sum(nil))))
	beforeKill, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	save("target-before-kill.conf", beforeKill)
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	save("writer-output.txt", logs.Bytes())
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if e == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("original child was not SIGKILLed", e, logs.String())
	}
	out, e := s.inspectIntrusionFactoryTransition(g, raw)
	if e != nil || out.State != "target" || !out.ForwardIntent || out.ForwardObserved {
		t.Fatal(out, e)
	}
	root, _, e := s.intrusionFactoryTransitionRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	intent, pin, e := intrusionRejoinRead(root, "forward.intent.json", "forward.intent.json", 8192)
	if e != nil {
		t.Fatal(e)
	}
	save("forward.intent.json", intent)
	planned, _, e := intrusionRejoinRead(root, "plan.json", "plan.json", 48<<10)
	if e != nil {
		t.Fatal(e)
	}
	save("plan.json", planned)
	recovery := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, recovery)
	if e = s.transitionIntrusionFactory(ctx, lock, g, raw, recovery, func(context.Context, string, string) error { return nil }); e != nil {
		t.Fatal(e)
	}
	plan, _, e := intrusionFactoryTransitionDerive(g, raw)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(data, plan.Before.Data) {
		t.Fatal("original factory not restored", e)
	}
	save("factory-restored.conf", data)
	again, after, e := intrusionRejoinRead(root, "forward.intent.json", "forward.intent.json", 8192)
	if e != nil || !bytes.Equal(intent, again) || pin != after {
		t.Fatal("original failed intent changed", e)
	}
	save("forward.intent-after.json", again)
	for _, name := range []string{"restore.intent.json", "restore.observed.json"} {
		data, _, e := intrusionRejoinRead(root, name, name, 8192)
		if e != nil {
			t.Fatal(e)
		}
		save(name, data)
	}
	if _, e = root.Lstat("forward.observed.json"); !os.IsNotExist(e) {
		t.Fatal("invented acknowledgement", e)
	}
	_, pending, e := s.intrusionBackendGuardPending()
	if e != nil || !bytes.Equal(pending, raw) {
		t.Fatal("closed whole migration from a file restore", e)
	}
	result, _ := json.Marshal(map[string]any{"passed": true, "child_pid": cmd.Process.Pid, "signal": "SIGKILL", "recovery_job": recovery, "forward_ack_exists": false, "backend_guard_kept": true, "no_native_Fail2ban_SSH_WAF": true})
	save("result.json", append(result, '\n'))
	t.Logf("original private writer PID %d killed once after rename; explicit recovery %s restored before image; no forward ACK; no native Fail2ban/SSH/WAF operation", cmd.Process.Pid, recovery)
}
