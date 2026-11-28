//go:build linux

package executor

import (
	"bytes"
	"context"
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
)

type intrusionM643ChildModel struct {
	SystemRoot  string `json:"system_root"`
	StateDir    string `json:"state_dir"`
	SecurityDir string `json:"security_dir"`
	Guard       []byte `json:"guard"`
	ActualBoot  string `json:"actual_boot"`
	Invocation  string `json:"invocation"`
}

// Test ELF only, fixed owned QA and unit. No release CLI/RPC accepts this
// model, executable, inherited fd, callback or private filesystem selector.
func intrusionM643OwnedScope(t *testing.T) (string, string, string) {
	t.Helper()
	if os.Getenv("PANEL_OWNED_M643") != "private-stage-death" {
		t.Skip("explicit owned component death test")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-panel-candidate-m554-debian12" || os.Geteuid() != 0 {
		t.Fatal("wrong owned QA")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Dir(exe)
	allowed := map[string]bool{"/var/lib/panel-m554-qa/m643-factory-custody-source": true, "/var/lib/panel-m554-qa/m643-factory-custody-final": true, "/var/lib/panel-m554-qa/m643-factory-custody-v2": true}
	if !allowed[base] || exe != base+"/executor.test" || os.Getenv("TMPDIR") != base+"/tmp" {
		t.Fatal("wrong fixed private QA path")
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !bytes.Contains(group, []byte("/panel-"+filepath.Base(base)+".service\n")) {
		t.Fatal("wrong source unit")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	inv := os.Getenv("INVOCATION_ID")
	if len(inv) != 32 {
		t.Fatal("missing original unit invocation")
	}
	return base, strings.TrimSpace(string(boot)), inv
}

func TestOwnedM643FactoryStageChild(t *testing.T) {
	base, boot, inv := intrusionM643OwnedScope(t)
	input := os.Getenv("PANEL_M643_CHILD_MODEL")
	if !strings.HasPrefix(input, base+"/tmp/") || filepath.Clean(input) != input {
		t.Fatal("wrong private child input")
	}
	info, err := os.Lstat(input)
	if err != nil || !hardeningManifestRecordInfo(info) || info.Mode().Perm() != 0600 || info.Size() > 2*intrusionBackendGuardBytes {
		t.Fatal("unsafe child input", err)
	}
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	var model intrusionM643ChildModel
	if decodeIntrusionV2JSON(raw, &model) != nil || model.ActualBoot != boot || model.Invocation != inv {
		t.Fatal("child original scope changed")
	}
	for _, path := range []string{model.SystemRoot, model.StateDir, model.SecurityDir} {
		if !strings.HasPrefix(path, base+"/tmp/") || filepath.Clean(path) != path {
			t.Fatal("child root outside private fixture")
		}
	}
	g, err := intrusionBackendGuardDecode(model.Guard)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: model.SystemRoot, StateDir: model.StateDir, SecurityDir: model.SecurityDir, Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("component child ran a native/service command")
		return "", nil
	}})
	lock := os.NewFile(3, "inherited-original-EX")
	if lock == nil {
		t.Fatal("missing inherited EX")
	}
	defer lock.Close()
	notify := os.NewFile(4, "original-parent-notify")
	if notify == nil {
		t.Fatal("missing original pipe")
	}
	defer notify.Close()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	err = s.transitionIntrusionFactory(ctx, lock, g, model.Guard, "", func(_ context.Context, _, stage string) error {
		if stage != "" {
			if _, err := notify.Write([]byte("STAGED\n")); err != nil {
				return err
			}
			// Original parent kills THIS owned child after observing the
			// durable receipt. No public fault or production process is used.
			select {}
		}
		return nil
	})
	t.Fatal("staged child returned without parent SIGKILL", err)
}

func TestOwnedM643FactoryStageSIGKILL(t *testing.T) {
	base, boot, inv := intrusionM643OwnedScope(t)
	s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
	before, err := s.readIntrusionColdFactoryPin()
	if err != nil {
		t.Fatal(err)
	}
	model := intrusionM643ChildModel{s.Config.SystemRoot, s.Config.StateDir, s.Config.SecurityDir, guard, boot, inv}
	data, err := json.Marshal(model)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(dir, "child-input.json")
	if err = os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join(base, "sigkill-evidence")
	if err = os.Mkdir(evidence, 0700); err != nil {
		t.Fatal("evidence already exists or is partial", err)
	}
	save := func(name string, data []byte) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(evidence, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		ce := f.Close()
		if err != nil || ce != nil {
			t.Fatal(err, ce)
		}
	}
	save("input.json", data)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.timeout=30s", "-test.run=^TestOwnedM643FactoryStageChild$")
	cmd.Env = append(os.Environ(), "PANEL_M643_CHILD_MODEL="+input)
	cmd.ExtraFiles = []*os.File{lock, write}
	var childLog bytes.Buffer
	cmd.Stdout = &childLog
	cmd.Stderr = &childLog
	if err = cmd.Start(); err != nil {
		write.Close()
		t.Fatal(err)
	}
	write.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	ready := make(chan error, 1)
	go func() {
		b := make([]byte, 7)
		_, e := io.ReadFull(read, b)
		if e == nil && !bytes.Equal(b, []byte("STAGED\n")) {
			e = fmt.Errorf("wrong child checkpoint")
		}
		ready <- e
	}()
	select {
	case err = <-ready:
		if err != nil {
			cmd.Wait()
			save("child.log", childLog.Bytes())
			t.Fatal("original child failed before checkpoint", err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("original child checkpoint timeout; no replay")
	}
	procRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	proc, err := parseProcStat(cmd.Process.Pid, string(procRaw), uint64(os.Getpagesize()))
	if err != nil {
		t.Fatal(err)
	}
	program, err := intrusionBackendProgramRead(exe, false)
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range []string{"plan.json", "forward.intent.json", "forward.stage.json"} {
		raw, err := r.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		save(name, raw)
	}
	leaf := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
	stage, err := s.readIntrusionFactoryStagePin(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	save("child.log", childLog.Bytes())
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("owned child was not SIGKILL", err, status)
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		t.Fatal("original EX lost", err)
	}
	intrusionColdFixtureFence(t, s, arm)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal("component recovery failed", err)
	}
	final, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || !final.RecoveryObserved || final.ForwardObserved || final.State != "before" {
		t.Fatal(final, err)
	}
	after, err := s.readIntrusionColdFactoryPin()
	if err != nil || after != before {
		t.Fatal("original factory rewritten", factory, err)
	}
	stagedAgain, err := s.readIntrusionFactoryStagePin(leaf)
	if err != nil || stagedAgain != stage {
		t.Fatal("original stage changed", err)
	}
	for _, name := range []string{"restore.intent.json", "restore.observed.json"} {
		raw, err := r.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		save(name, raw)
	}
	if _, err = r.Lstat("forward.observed.json"); !os.IsNotExist(err) {
		t.Fatal("invented forward ACK", err)
	}
	_, pending, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(pending, guard) {
		t.Fatal("original guard changed", err)
	}
	result, _ := json.MarshalIndent(map[string]any{"passed": true, "scope": "private staged file producer SIGKILL; constructed service/kernel/observer unit; NOT production Root/F2B/timer recovery", "actual_boot": boot, "invocation": inv, "child_pid": cmd.Process.Pid, "child_start_ticks": proc.StartTime, "child_program": program, "signal": 9, "before": before, "after": after, "stage": stage, "final": final, "original_guard_retained": true}, "", "  ")
	save("result.json", append(result, '\n'))
	t.Log("owned staged producer SIGKILL and original inode-preserving component recovery passed")
}
