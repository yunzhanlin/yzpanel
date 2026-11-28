//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const mysqlStartWindowQA = "/var/lib/panel-m333-qa/m404-start-window-v1"

// Only the private test child stops itself. No task or product CLI exposes a
// checkpoint. The parent kills this exact child, never the original services.
func TestMySQLRehearsalStartWindowChild(t *testing.T) {
	path := os.Getenv("PANEL_M404_START_CHILD_FILE")
	if path == "" {
		t.Skip("explicit private start-window child required")
	}
	host, _ := os.Hostname()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || filepath.Dir(filepath.Dir(path)) != mysqlStartWindowQA || filepath.Base(path) != "request.json" {
		t.Fatal("unbound child")
	}
	var in mysqlRehearsalRequest
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &in) != nil {
		t.Fatal(e)
	}
	_, e = prepareMySQLRehearsalCheckpointAt(t.Context(), filepath.Dir(path)+"/records", "/var/lib/panel-m333-qa/m400-object-positive-v1/"+in.Server.ReleaseID+"/backups", in, func() error { return syscall.Kill(os.Getpid(), syscall.SIGSTOP) })
	t.Fatal("original checkpoint child must be killed, not replayed", e)
}

func TestMySQLRehearsalActualUnobservedStartRecovery(t *testing.T) {
	if os.Getenv("PANEL_M404_START_WINDOW_QA") != "owned-v1" {
		t.Skip("explicit private real start-window acceptance required")
	}
	host, _ := os.Hostname()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(mysqlStartWindowQA); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original producer exists; do not replay")
	}
	if e := os.Mkdir(mysqlStartWindowQA, 0700); e != nil {
		t.Fatal(e)
	}
	report := map[string]any{"started_at": core.Now(), "installed_normal_restore_tested": false, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(mysqlStartWindowQA+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	defer func() { report["passed"] = !t.Failed(); report["finished_at"] = core.Now(); persist() }()
	for _, release := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		if !t.Run(release, func(t *testing.T) {
			var prior struct {
				Request mysqlRehearsalRequest `json:"request"`
				Passed  bool                  `json:"positive_check_passed"`
			}
			raw, e := os.ReadFile("/var/lib/panel-m333-qa/m400-object-positive-v1/" + release + "-result.json")
			if e != nil || json.Unmarshal(raw, &prior) != nil || !prior.Passed {
				t.Fatal("retained archive evidence", e)
			}
			in := prior.Request
			in.JobID = core.ID()
			in.AttemptID = core.ID()
			folder := mysqlStartWindowQA + "/" + release
			if e = os.Mkdir(folder, 0700); e != nil {
				t.Fatal(e)
			}
			input := folder + "/request.json"
			if e = writeJSON(input, in); e != nil {
				t.Fatal(e)
			}
			child := exec.Command(os.Args[0], "-test.v", "-test.count=1", "-test.timeout=160s", "-test.run=^TestMySQLRehearsalStartWindowChild$")
			child.Env = append(os.Environ(), "PANEL_M404_START_CHILD_FILE="+input)
			log, e := os.OpenFile(folder+"/child.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer log.Close()
			child.Stdout, child.Stderr = log, log
			if e = child.Start(); e != nil {
				t.Fatal(e)
			}
			waited := false
			defer func() {
				if !waited {
					_ = child.Process.Kill()
					_ = child.Wait()
				}
			}()
			deadline := time.Now().Add(150 * time.Second)
			for {
				status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", child.Process.Pid))
				if err != nil {
					t.Fatal("original child disappeared", err)
				}
				if strings.Contains(string(status), "State:\tT ") {
					break
				}
				if strings.Contains(string(status), "State:\tZ ") || time.Now().After(deadline) {
					t.Fatal("original child did not reach checkpoint", string(status))
				}
				time.Sleep(100 * time.Millisecond)
			}
			base := folder + "/records"
			dir := base + "/" + in.AttemptID
			rec, e := readMySQLRehearsal(dir, in)
			if e != nil || rec.Phase != "starting" || rec.StateIdentity != nil || rec.PID != 0 {
				t.Fatal("window already bound", e)
			}
			original, _ := os.ReadFile(dir + "/record.json")
			p, _ := planMySQLRehearsal(in)
			live, e := observeMySQLRehearsal(t.Context(), p, rec)
			if e != nil || live.PID <= 1 || live.StateIdentity == nil {
				t.Fatal("original private invocation not live", e)
			}
			if e = child.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			e = child.Wait()
			waited = true
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatal("original child was not killed", e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
			defer cancel()
			if e = stopMySQLRehearsalAt(ctx, base, in); e != nil {
				t.Fatal("bind original live invocation before stop", e)
			}
			stopped, e := readMySQLRehearsal(dir, in)
			if e != nil || stopped.Phase != "stopped" || stopped.StateIdentity == nil || *stopped.StateIdentity != *live.StateIdentity || stopped.PID != live.PID || stopped.InvocationID != live.InvocationID {
				t.Fatal("lost original binding", e)
			}
			bytes, _ := os.ReadFile(dir + "/record.json")
			if e = stopMySQLRehearsalAt(ctx, base, in); e != nil {
				t.Fatal(e)
			}
			again, _ := os.ReadFile(dir + "/record.json")
			if string(bytes) != string(again) {
				t.Fatal("idempotent stop rewrote record")
			}
			c, e := cleanupMySQLRehearsalAt(ctx, base, in, nil)
			if e != nil || c.Phase != "completed" {
				t.Fatal("original cleanup", e)
			}
			report["cases"] = append(report["cases"].([]map[string]any), map[string]any{"request": in, "original_unbound_record_SHA256": core.Hash(string(original)), "child_PID": child.Process.Pid, "child_signal": "SIGKILL", "original_invocation": live.InvocationID, "original_private_PID": live.PID, "stopped_record_SHA256": core.Hash(string(bytes)), "cleanup_phase": c.Phase})
			persist()
		}) {
			break
		}
	}
}
