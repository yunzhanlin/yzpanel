//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"local/panel/internal/core"
)

func TestNginxManagedReloadNative(t *testing.T) {
	if os.Getenv("PANEL_QA_NGINX_SERVICE_RELOAD") != "1" {
		t.Skip("requires owned AMD64 Linux fixture with Nginx")
	}
	const binary = "/usr/sbin/nginx"
	if os.Geteuid() != 0 {
		t.Fatal("requires root of the private fixture")
	}
	// Root-owned lock files cannot have a world-writable ancestor.
	t.Setenv("TMPDIR", "/run")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()

	var master *exec.Cmd
	var conf string
	reloads := 0
	service := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		command := strings.Join(args, " ")
		switch {
		case name == "/usr/bin/systemctl" && command == "show nginx --property=ActiveState,MainPID":
			return fmt.Sprintf("ActiveState=active\nMainPID=%d\n", master.Process.Pid), nil
		case name == "/usr/bin/systemctl" && command == "show nginx --property=ActiveState,SubState,MainPID,Job,Result":
			return fmt.Sprintf("ActiveState=active\nSubState=running\nMainPID=%d\nJob=\nResult=success\n", master.Process.Pid), nil
		case name == "/usr/bin/systemctl" && command == "reload nginx":
			reloads++
			return "", master.Process.Signal(syscall.SIGHUP)
		case name == binary && (command == "-v" || command == "-t -c "+conf):
			value, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			return string(value), err
		default:
			return "", fmt.Errorf("unexpected fixture command %q", command)
		}
	})
	service.Config.SystemRoot = "/"
	conf = filepath.Join(service.Config.StateDir, "nginx.conf")
	service.Config.NginxConf = conf
	include := filepath.Join(service.Config.StateDir, "server.inc")
	config := fmt.Sprintf("daemon off;\nworker_processes 1;\npid %s;\nerror_log stderr;\nevents { worker_connections 32; }\nhttp { access_log off; include %s; }\n", filepath.Join(service.Config.StateDir, "nginx.pid"), include)
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(conf, config)
	vhost := func(value string) string {
		return fmt.Sprintf("server { listen %s; add_header X-QA-Worker $pid; return 200 '%s'; }\n", address, value)
	}
	write(include, vhost("before"))
	// The independent master has a private prefix, PID file, listener and
	// process group. The fixture runner can only signal that specific process.
	master = exec.Command(binary, "-c", conf)
	master.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	master.Stderr = &stderr
	if err := master.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-master.Process.Pid, syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- master.Wait() }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-master.Process.Pid, syscall.SIGKILL)
			<-done
		}
		if t.Failed() {
			t.Log(stderr.String())
		}
	})

	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	t.Cleanup(client.CloseIdleConnections)
	probe := func() (string, string, error) {
		r, err := client.Get("http://" + address + "/")
		if err != nil {
			return "", "", err
		}
		defer r.Body.Close()
		data, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if r.StatusCode != 200 || r.Header.Get("X-QA-Worker") == "" {
			return "", "", errors.New("private test worker not ready")
		}
		return string(data), r.Header.Get("X-QA-Worker"), err
	}
	var oldWorker string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(25 * time.Millisecond) {
		value, pid, err := probe()
		if err == nil && value == "before" {
			oldWorker = pid
			break
		}
	}
	if oldWorker == "" {
		t.Fatal("private Nginx did not serve")
	}
	handler := http.NewServeMux()
	service.nginxInspectionRoutes(handler)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(method, path, strings.NewReader(body)))
		return result
	}
	inspected := call("GET", "/v1/runtimes/nginx/inspection", "")
	var status struct {
		Revision string `json:"reload_revision"`
	}
	if err := json.Unmarshal(inspected.Body.Bytes(), &status); err != nil || inspected.Code != 200 || len(status.Revision) != 64 {
		t.Fatal("active worker revision unavailable", inspected.Code, inspected.Body.String(), err)
	}
	path, body := "/v1/runtimes/nginx/reload", `{"expected_revision":"`+status.Revision+`"}`
	write(include, "bad_nginx_directive;\n")
	if w := call("POST", path, body); w.Code != 409 || reloads != 0 {
		t.Fatal("invalid configuration reached signal", w.Code, w.Body.String(), reloads)
	}
	write(include, vhost("after"))
	if w := call("POST", path, body); w.Code != 200 {
		t.Fatal("valid Nginx reload failed", w.Code, w.Body.String())
	} else {
		var result core.NginxReloadResult
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !result.ValidFor(core.NginxReloadRequest{ExpectedRevision: status.Revision}) || result.MainPID != master.Process.Pid {
			t.Fatal("invalid native receipt", w.Body.String(), err)
		}
	}
	value, newWorker, err := probe()
	if err != nil || value != "after" || newWorker == oldWorker || newWorker == strconv.Itoa(master.Process.Pid) {
		t.Fatal("new worker did not serve updated included configuration", value, oldWorker, newWorker, err)
	}
	if w := call("POST", path, body); w.Code != 409 || reloads != 1 {
		t.Fatal("old revision reissued the reload", w.Code, reloads)
	}
	if content, err := os.ReadFile(conf); err != nil || string(content) != config {
		t.Fatal("reload changed the main configuration", err)
	}
}

func TestNginxDiagnosticsMetricsQueryDoesNotReadLogs(t *testing.T) {
	calls := 0
	service := testService(t, func(_ context.Context, command string, args ...string) (string, error) {
		calls++
		if command != "/usr/bin/systemctl" || strings.Join(args, " ") != "show nginx.service --property=TasksCurrent,MemoryCurrent,CPUUsageNSec,InvocationID" {
			t.Fatal("metrics-only diagnostics made an unexpected native request", command, args)
		}
		return "TasksCurrent=0\nMemoryCurrent=18446744073709551615\nInvocationID=0123456789abcdef0123456789abcdef\n", nil
	})
	url := "/v1/runtimes/nginx/diagnostics"
	rec := httptest.NewRecorder()
	service.nginxDiagnostics(rec, httptest.NewRequest(http.MethodGet, url+"?metrics=0", nil))
	if rec.Code != http.StatusBadRequest || calls != 0 {
		t.Fatal("unsupported option reached native diagnostics", rec.Code, calls)
	}
	rec = httptest.NewRecorder()
	service.nginxDiagnostics(rec, httptest.NewRequest(http.MethodGet, url+"?metrics=1", nil))
	var out struct {
		Metrics       map[string]uint64 `json:"metrics"`
		LogRestricted bool              `json:"log_restricted"`
	}
	err := json.Unmarshal(rec.Body.Bytes(), &out)
	tasks, ok := out.Metrics["tasks"]
	if rec.Code != http.StatusOK || calls != 1 || err != nil || len(out.Metrics) != 1 || !ok || tasks != 0 ||
		!out.LogRestricted || strings.Contains(rec.Body.String(), "error_log_path") ||
		!strings.Contains(rec.Body.String(), "0123456789abcdef0123456789abcdef") {
		t.Fatal("metrics-only diagnostics did not remain limited", rec.Code, rec.Body.String(), err)
	}
}
