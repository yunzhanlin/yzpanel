//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type mysqlRestoreAbortNativeClaim struct {
	FS         mysqlWholeRestoreLifecycleFS `json:"filesystem"`
	Operation  core.DatabaseOperation       `json:"operation"`
	ProgramSHA string                       `json:"program_SHA256"`
	BootID     string                       `json:"boot_id"`
}

func TestMySQLRestoreAbortPrivateProducerChild(t *testing.T) {
	base := os.Getenv("PANEL_M442_ABORT_CHILD")
	if base == "" || os.Geteuid() != 0 {
		t.Skip("explicit owned private cancellation producer only")
	}
	if base != "/var/lib/panel-m410-qa/m442-abort-native-v1" {
		t.Fatal("foreign claim")
	}
	var claim mysqlRestoreAbortNativeClaim
	raw, e := rehearsalPrivateBytes(base, "claim.json", 128<<10)
	if e != nil || decodeNginxGuardObject(raw, &claim) != nil {
		t.Fatal(e)
	}
	program, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	digest, e := verifiedRuntimeFileSHA(program)
	if e != nil || digest != claim.ProgramSHA {
		t.Fatal("original program changed", e)
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != claim.BootID {
		t.Fatal("original boot changed")
	}
	for _, p := range []string{claim.FS.Data.Authority.State, claim.FS.Data.Authority.Jobs, claim.FS.Data.Authority.Guards, claim.FS.Data.Authority.Overwrites, claim.FS.Data.Authority.Config, claim.FS.Data.Authority.Backups, claim.FS.Data.Plans, claim.FS.Data.Environments, claim.FS.Registry} {
		if !strings.HasPrefix(p, base+"/") {
			t.Fatal("claim escaped owned fixture")
		}
	}
	calls := 0
	_, e = abortUnacceptedMySQLRestoreAt(t.Context(), claim.FS, claim.Operation, func(context.Context) error {
		calls++
		if calls == 2 {
			var j mysqlJob
			if e := mysqlMaintenancePrivateJSON(claim.FS.Data.Authority.Jobs, claim.Operation.JobID+".json", 2<<20, &j); e != nil || j.DispatchAbort == nil {
				t.Fatal("original intent not durable", e)
			}
			if e := writeJSON(base+"/producer-before-proof.json", map[string]any{"PID": os.Getpid(), "program_SHA256": digest, "abort_binding": j.DispatchAbort.Binding, "at": core.Now()}); e != nil {
				return e
			}
			for {
				time.Sleep(time.Second)
			}
		}
		return nil
	})
	t.Fatal("producer unexpectedly left pre-proof window", e)
}

func TestMySQLRestoreAbortActualKilledProducerAndLostControlReply(t *testing.T) {
	if os.Getenv("PANEL_M442_ABORT_NATIVE") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 cancellation failure acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const base = "/var/lib/panel-m410-qa/m442-abort-native-v1"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_kind": "new_synthetic_private_Root_metadata", "no_real_mysql_instance_or_SQL": true, "installed_Root_or_Core_killed": false, "source_installed": false, "normal_installed_API": false, "full_P0_passed": false}
	save := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	save()
	original, op := unacceptedRestoreFixture(t)
	fs := mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: mysqlMaintenanceAuthorityFS{State: base + "/state", Jobs: base + "/jobs", Guards: base + "/guards", Overwrites: base + "/overwrites", Config: base + "/config", Backups: base + "/archives"}, Plans: base + "/plans", Environments: base + "/environments"}, Registry: base + "/registry"}
	a := fs.Data.Authority
	for _, d := range []string{a.State, a.Jobs, a.Guards, a.Overwrites, a.Config, a.Backups, fs.Data.Plans, fs.Data.Environments, fs.Registry, filepath.Join(a.Config, op.Server.ID), filepath.Join(a.Config, op.Server.ID, "databases"), filepath.Join(a.Backups, op.Server.ID)} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for dest, source := range map[string]string{filepath.Join(a.Config, op.Server.ID, "instance.json"): filepath.Join(original.Data.Authority.Config, op.Server.ID, "instance.json"), filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"): filepath.Join(original.Data.Authority.Config, op.Server.ID, "databases", op.Database.ID+".json")} {
		raw, e := os.ReadFile(source)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(dest, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{filepath.Join(a.State, "runtime-lifecycle.lock"), filepath.Join(a.Jobs, op.Server.ID+".lock")} {
		if e := os.WriteFile(p, nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	program, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	digest, e := verifiedRuntimeFileSHA(program)
	if e != nil {
		t.Fatal(e)
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Fatal(e)
	}
	claim := mysqlRestoreAbortNativeClaim{FS: fs, Operation: op, ProgramSHA: digest, BootID: strings.TrimSpace(string(boot))}
	if e = writeJSON(base+"/claim.json", claim); e != nil {
		t.Fatal(e)
	}
	log, e := os.OpenFile(base+"/producer.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd := exec.Command(program, "-test.v", "-test.count=1", "-test.timeout=5m", "-test.run=^TestMySQLRestoreAbortPrivateProducerChild$")
	cmd.Env = append(os.Environ(), "PANEL_M442_ABORT_CHILD="+base)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	marker := base + "/producer-before-proof.json"
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, e = os.Stat(marker); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	var observed struct {
		PID          int    `json:"PID"`
		ProgramSHA   string `json:"program_SHA256"`
		AbortBinding string `json:"abort_binding"`
	}
	raw, e := rehearsalPrivateBytes(base, "producer-before-proof.json", 16<<10)
	if e != nil || json.Unmarshal(raw, &observed) != nil || observed.PID != cmd.Process.Pid || observed.ProgramSHA != digest {
		t.Fatal("owned live producer marker", e)
	}
	exe, e := os.Open(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "exe"))
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(exe, 128<<20))
	st, se := exe.Stat()
	_ = exe.Close()
	if e != nil || se != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != digest {
		t.Fatal("live producer identity", e, se)
	}
	if e = cmd.Process.Signal(syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	e = cmd.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("owned producer was not actually killed", e)
	}
	var j mysqlJob
	if e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &j); e != nil || j.DispatchAbort == nil || j.DispatchAbort.Binding != observed.AbortBinding {
		t.Fatal("original persisted intent lost", e)
	}
	if _, e = readMySQLWholeNoWorkAt(a, op); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("producer published proof before kill", e)
	}
	if pending, e := mysqlDispatchAbortPendingAt(a, j); e != nil || !pending {
		t.Fatal("killed producer released original references", e)
	}
	report["operation"], report["filesystem"], report["producer_PID"], report["producer_killed_by_SIGKILL"], report["original_abort"] = op, fs, observed.PID, true, *j.DispatchAbort
	save()
	mux := http.NewServeMux()
	control := mysqlRestoreAbortHandler(func(c context.Context, in core.DatabaseOperation) (core.DatabaseResult, error) {
		return abortUnacceptedMySQLRestoreAt(c, fs, in, func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, in.JobID) })
	})
	mux.HandleFunc("POST /v1/databases/restore-aborts/{id}", func(w http.ResponseWriter, r *http.Request) {
		buffer := httptest.NewRecorder()
		control.ServeHTTP(buffer, r)
		if buffer.Code != 200 {
			w.WriteHeader(buffer.Code)
			_, _ = w.Write(buffer.Body.Bytes())
			return
		}
		conn, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		_ = conn.Close()
	})
	mux.HandleFunc("GET /v1/databases/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != op.JobID {
			w.WriteHeader(404)
			return
		}
		view, e := observeMySQLWholeNoWorkAt(a, op)
		if e != nil {
			w.WriteHeader(409)
			return
		}
		respond(w, 200, view)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	client := &core.ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "tcp", strings.TrimPrefix(ts.URL, "http://"))
	}}}}
	var discarded core.DatabaseResult
	e = client.Call(t.Context(), "POST", "/v1/databases/restore-aborts/"+op.JobID, op, &discarded)
	if e == nil {
		t.Fatal("actual TCP control reply was not lost")
	}
	report["lost_control_reply"] = e.Error()
	var result core.DatabaseResult
	if e = client.Call(t.Context(), "GET", "/v1/databases/jobs/"+op.JobID, nil, &result); e != nil || core.ValidateDatabaseRestoreNoWork(op, result) != nil {
		t.Fatal("same original GET did not recover durable closure", e)
	}
	paths := []string{filepath.Join(a.Jobs, op.JobID+".json"), filepath.Join(a.Guards, op.JobID+".no-work.json")}
	kept := map[string][]byte{}
	for _, p := range paths {
		kept[p], _ = os.ReadFile(p)
	}
	if _, e = abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed original process/current revision rechecked"); return nil }); e != nil {
		t.Fatal(e)
	}
	for p, b := range kept {
		after, _ := os.ReadFile(p)
		if !bytes.Equal(b, after) {
			t.Fatal("original closure rewritten")
		}
	}
	if e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &j); e != nil || j.DispatchAbort.Binding != observed.AbortBinding {
		t.Fatal("original cancellation changed", e)
	}
	if pending, e := mysqlDispatchAbortPendingAt(a, j); e != nil || pending {
		t.Fatal("closed original retained references", e)
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), a, op.Server.ID, core.ID()); e != nil {
		t.Fatal("closed original reservation retained", e)
	}
	report["result"], report["original_intent_and_proof_unchanged"], report["passed"] = result, true, true
	save()
}
