//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryExecutionCommandKeepsPrivateInputOffArgumentsAndEnvironment(t *testing.T) {
	out, e := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	id := core.ID()
	in := RecoveryWorkerInput{"private-fixture-passphrase", strings.Repeat("a", 64), core.Hash("source")}
	cmd, e := recoveryWorkerCommand(id, in, out)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range append(cmd.Args, cmd.Env...) {
		if strings.Contains(s, in.Passphrase) || strings.Contains(s, in.ProgressToken) {
			t.Fatal("private input exposed")
		}
	}
	raw, e := io.ReadAll(cmd.Stdin)
	if e != nil {
		t.Fatal(e)
	}
	var got RecoveryWorkerInput
	if json.Unmarshal(raw, &got) != nil || got != in || cmd.Stdout != out || cmd.Stderr != out {
		t.Fatal("private channel changed")
	}
	if _, e = recoveryWorkerCommand("../other", in, out); e == nil {
		t.Fatal("arbitrary unit accepted")
	}
	in.ProgressToken = "short"
	if _, e = recoveryWorkerCommand(id, in, out); e == nil {
		t.Fatal("invalid capability accepted")
	}
}

func TestRecoveryExecutionUninstalledRootNeverAdvertisesOrLaunches(t *testing.T) {
	s := New(Config{SystemRoot: t.TempDir()})
	if s.recoveryExecutionAvailable(context.Background()) {
		t.Fatal("fixture advertised installed execution")
	}
	id := core.ID()
	_, e := s.startRecoveryExecution(context.Background(), id, core.RecoveryExecutionRequest{ConfirmID: id, SnapshotSHA256: core.Hash("source"), PrecheckCheckedAt: core.Now(), ProgressToken: strings.Repeat("a", 64), Passphrase: "private-fixture-password"})
	if e == nil {
		t.Fatal("uninstalled root accepted execution")
	}
	if _, e = os.Stat(s.systemPath(recoveryControlBase)); !os.IsNotExist(e) {
		t.Fatal("unavailable execution wrote state")
	}
}

func TestRecoveryExecutionQueuedAndLiveSubmissionCannotRotateOrDuplicate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private launch receipts")
	}
	s := New(Config{SystemRoot: t.TempDir()})
	if e := os.MkdirAll(s.systemPath("/var/lib/panel-executor"), 0700); e != nil {
		t.Fatal(e)
	}
	id := core.ID()
	in := core.RecoveryExecutionRequest{ConfirmID: id, SnapshotSHA256: core.Hash("source"), PrecheckCheckedAt: core.Now(), ProgressToken: strings.Repeat("a", 64), Passphrase: "private-fixture-password"}
	control := recoveryRunControl{Format: "panel-recovery-control-v1", TokenHash: core.Hash(in.ProgressToken), SnapshotSHA256: in.SnapshotSHA256, Status: core.RecoveryRunStatus{ID: id, State: "queued", UpdatedAt: core.Now(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}}
	if e := s.writeRecoveryControl(control); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(s.systemPath(recoveryControlBase), id+".json")
	before, _ := os.Stat(path)
	raw, _ := os.ReadFile(path)
	for _, units := range [][]recoveryExecutionUnit{nil, {{Unit: recoveryWorkerUnit(id)}}} {
		if got, handled, e := s.existingRecoveryExecution(id, in, units); e != nil || !handled || got.ID != id || got.State != "queued" {
			t.Fatal("original request was not reused", e)
		}
		bad := in
		bad.ProgressToken = strings.Repeat("b", 64)
		if _, handled, e := s.existingRecoveryExecution(id, bad, units); e == nil || !handled {
			t.Fatal("progress capability rotated")
		}
		bad = in
		bad.SnapshotSHA256 = core.Hash("different")
		if _, handled, e := s.existingRecoveryExecution(id, bad, units); e == nil || !handled {
			t.Fatal("source changed")
		}
	}
	if _, handled, e := s.existingRecoveryExecution(id, in, []recoveryExecutionUnit{{Unit: recoveryWorkerUnit(core.ID())}}); e == nil || !handled {
		t.Fatal("another live worker ignored")
	}
	after, _ := os.Stat(path)
	data, _ := os.ReadFile(path)
	if !os.SameFile(before, after) || !bytes.Equal(raw, data) || before.ModTime() != after.ModTime() {
		t.Fatal("submission replay rewrote original receipt")
	}
}

func TestRecoveryExecutionRealCommandChannelSurvivesInvoker(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M278_REAL_STARTER") != "1" {
		t.Skip("explicit owned Debian12 launch-channel fixture")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-recovery595-clean-debian12" {
		t.Fatal("unexpected fixture host")
	}
	id := core.ID()
	work := t.TempDir()
	os.Chmod(work, 0700)
	in := RecoveryWorkerInput{"owned-channel-" + core.ID(), strings.Repeat("a", 64), core.Hash("source")}
	null, e := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer null.Close()
	cmd, e := recoveryWorkerCommand(id, in, null)
	if e != nil {
		t.Fatal(e)
	}
	// Substitute only this test's child program. Production has no executable
	// or command field: it always starts the installed recovery worker.
	program := "import sys,json,pathlib,hashlib,time;v=json.load(sys.stdin);p=pathlib.Path(sys.argv[1]);(p/'ready').write_text(hashlib.sha256(v['passphrase'].encode()).hexdigest());v.clear();time.sleep(4);(p/'done').write_text('complete')"
	cmd.Args = append(cmd.Args[:len(cmd.Args)-3], "/usr/bin/python3", "-c", program, work)
	unit := recoveryWorkerUnit(id)
	defer exec.Command("/usr/bin/systemctl", "stop", unit).Run()
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, e = os.Stat(filepath.Join(work, "ready")); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stdin handoff not acknowledged")
		}
		time.Sleep(50 * time.Millisecond)
	}
	data, e := os.ReadFile(filepath.Join(work, "ready"))
	sum := sha256.Sum256([]byte(in.Passphrase))
	if e != nil || string(data) != hex.EncodeToString(sum[:]) {
		t.Fatal("private input changed")
	}
	pid, e := exec.Command("/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value").Output()
	if e != nil || strings.TrimSpace(string(pid)) == "0" {
		t.Fatal("fixture not live")
	}
	for _, name := range []string{"cmdline", "environ"} {
		data, e = os.ReadFile(filepath.Join("/proc", strings.TrimSpace(string(pid)), name))
		if e != nil || bytes.Contains(data, []byte(in.Passphrase)) {
			t.Fatal("private input outside stdin")
		}
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = cmd.Wait()
	for {
		data, e = os.ReadFile(filepath.Join(work, "done"))
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not survive original invoker")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if string(data) != "complete" {
		t.Fatal("fixture completion differs")
	}
}
