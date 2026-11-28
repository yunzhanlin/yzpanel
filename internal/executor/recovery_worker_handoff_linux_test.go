//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestRecoveryWorkerActualSystemdPipeSurvivesInvoker(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_M273_REAL_WORKER") != "1" {
		t.Skip("explicit isolated root handoff acceptance required")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-precheck585-clean-debian12" {
		t.Fatal("unexpected handoff host")
	}
	base := "/var/lib/panel-executor/m273-handoff-tests"
	if e := os.MkdirAll(base, 0700); e != nil {
		t.Fatal(e)
	}
	anchor, e := openPrivateBackupRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	anchor.Close()
	work, e := os.MkdirTemp(base, "owned-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(work)
	unit := "panel-recovery-m273-pipe-" + core.ID() + ".service"
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", unit)
	}()
	// Only a generated fixture secret travels on stdin. The child publishes
	// its digest, then continues after the systemd-run invoker is killed.
	secret := "owned-inmemory-" + core.ID()
	payload, _ := json.Marshal(map[string]string{"secret": secret})
	want := sha256.Sum256([]byte(secret))
	program := "import sys,json,hashlib,pathlib,time,os;os.umask(0o077);v=json.load(sys.stdin);p=pathlib.Path(sys.argv[1]);(p/'ready').write_text(hashlib.sha256(v['secret'].encode()).hexdigest());v.clear();time.sleep(8);(p/'done').write_text('completed')"
	cmd := exec.Command("/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit="+unit, "--property=UMask=0077", "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes", "/usr/bin/python3", "-c", program, work)
	cmd.Stdin = bytes.NewReader(payload)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(30 * time.Second)
	ready := filepath.Join(work, "ready")
	for {
		if _, e = os.Stat(ready); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("private handoff did not acknowledge input")
		}
		time.Sleep(30 * time.Millisecond)
	}
	data, e := os.ReadFile(ready)
	if e != nil || string(data) != hex.EncodeToString(want[:]) {
		t.Fatal("stdin secret digest differs", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pid, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
	if e != nil || strings.TrimSpace(pid) == "0" {
		t.Fatal("worker not independently owned", e)
	}
	for _, name := range []string{"cmdline", "environ"} {
		data, e = os.ReadFile(filepath.Join("/proc", strings.TrimSpace(pid), name))
		if e != nil || bytes.Contains(data, []byte(secret)) {
			t.Fatal("secret appeared outside private input channel", name, e)
		}
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	state, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value")
	if e != nil || state != pid {
		t.Fatal("invoker death killed or replaced worker", e)
	}
	deadline = time.Now().Add(30 * time.Second)
	for {
		data, e = os.ReadFile(filepath.Join(work, "done"))
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("independent worker did not finish after invoker death")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if string(data) != "completed" {
		t.Fatal("worker completion receipt differs")
	}
	cmd.Wait()
	entries, _ := os.ReadDir(work)
	for _, entry := range entries {
		data, e = os.ReadFile(filepath.Join(work, entry.Name()))
		if e != nil || bytes.Contains(data, []byte(secret)) {
			t.Fatal("plaintext secret persisted", e)
		}
	}
	t.Log("systemd worker consumed private stdin; argv/environment contain no secret; same worker survived invoker SIGKILL and completed")
}
