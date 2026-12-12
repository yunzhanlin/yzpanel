//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestNginxServiceControlNativeSystemd(t *testing.T) {
	if os.Getenv("PANEL_QA_NGINX_NATIVE_CONTROL") != "1" {
		t.Skip("requires owned AMD64 QA guest and isolated native services")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 {
		t.Fatal("native service fixture requires the named owned guest")
	}
	t.Setenv("TMPDIR", "/run")
	const binary = "/usr/sbin/nginx"
	if path, err := nginxReleaseBinary("nginx-system"); err != nil || path != binary {
		t.Fatal("system Nginx missing from native fixture", path, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	suffix := core.ID()[:12]
	webUnit, gatewayUnit := "panel-qa-web-"+suffix+".service", "panel-qa-gateway-"+suffix+".service"
	run := func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/systemctl" {
			args = append([]string(nil), args...)
			for i, arg := range args {
				switch arg {
				case "nginx.service", "nginx":
					args[i] = webUnit
				case "panel-gateway":
					args[i] = gatewayUnit
				}
			}
		}
		return RunCommand(ctx, command, args...)
	}
	service := testService(t, run)
	if selected, err := service.nginxBinary(); err != nil || selected != binary {
		t.Fatal("QA must use fixed system Nginx", selected, err)
	}
	root := service.Config.StateDir
	service.Config.SystemRoot = root
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/proc", filepath.Join(root, "proc")); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	gatewaySocket := service.systemPath("/run/panel-gateway/health.sock")
	if err := os.MkdirAll(filepath.Dir(gatewaySocket), 0700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "nginx.conf")
	gatewayConf := filepath.Join(root, "gateway.conf")
	server := fmt.Sprintf("server { listen %s; add_header X-QA-Worker $pid; return 200 'qa-control'; }", address)
	gatewayServer := fmt.Sprintf("server { listen unix:%s; location = /health { return 200 '{\"component\":\"panel-gateway\",\"format\":2}'; } }", gatewaySocket)
	for _, item := range []struct{ unit, path, server string }{{webUnit, conf, server}, {gatewayUnit, gatewayConf, gatewayServer}} {
		write(item.path, fmt.Sprintf("daemon off; worker_processes 1; pid %s; error_log stderr; events { worker_connections 32; } http { access_log off; %s }", item.path+".pid", item.server))
		unitPath := filepath.Join("/run/systemd/system", item.unit)
		if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("private test unit already exists", unitPath, err)
		}
		write(unitPath, "[Service]\nType=simple\nKillSignal=SIGQUIT\nKillMode=mixed\nTimeoutStopSec=5s\nExecStart="+binary+" -c "+item.path+"\nExecReload=/bin/kill -HUP $MAINPID\n")
		t.Cleanup(func() {
			cleanup, done := context.WithTimeout(context.Background(), 15*time.Second)
			defer done()
			_, _ = RunCommand(cleanup, "/usr/bin/systemctl", "stop", item.unit)
			if err := os.Remove(unitPath); err != nil {
				t.Error(err)
			}
			_, _ = RunCommand(cleanup, "/usr/bin/systemctl", "daemon-reload")
		})
	}
	service.Config.NginxConf = conf
	manager := func(args ...string) {
		t.Helper()
		if output, err := RunCommand(ctx, "/usr/bin/systemctl", args...); err != nil {
			t.Fatal(args, output, err)
		}
	}
	manager("daemon-reload")
	manager("start", gatewayUnit)
	if err := service.gatewayProcessCheck(ctx); err != nil {
		t.Fatal("independent private gateway not ready", err)
	}
	mux := http.NewServeMux()
	service.nginxInspectionRoutes(mux)
	inspect := func() (string, []string) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/runtimes/nginx/inspection", nil).WithContext(ctx))
		var status struct {
			Revision string   `json:"service_revision"`
			Actions  []string `json:"service_actions"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != 200 || len(status.Revision) != 64 {
			t.Fatal("service inspection is not actionable", w.Code, w.Body.String(), err)
		}
		return status.Revision, status.Actions
	}
	control := func(action, rev string, wanted int) core.NginxControlResult {
		t.Helper()
		in := core.NginxControlRequest{Action: action, ExpectedRevision: rev}
		body, _ := json.Marshal(in)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/runtimes/nginx/service", strings.NewReader(string(body))).WithContext(ctx))
		if w.Code != wanted {
			t.Fatal(action, w.Code, w.Body.String())
		}
		var result core.NginxControlResult
		if wanted == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !result.ValidFor(in) {
				t.Fatal("invalid native completion", w.Body.String(), err)
			}
		}
		return result
	}
	probe := func() (string, error) {
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		res, err := client.Get("http://" + address)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 128))
		if err != nil || res.StatusCode != 200 || string(body) != "qa-control" {
			return "", fmt.Errorf("private website response did not match: %s", body)
		}
		return res.Header.Get("X-QA-Worker"), nil
	}

	rev, actions := inspect()
	if strings.Join(actions, ",") != "start" {
		t.Fatal("stopped service should only offer start", actions)
	}
	first := control("start", rev, 200)
	worker, err := probe()
	if err != nil || worker == "" {
		t.Fatal("website not served after start", worker, err)
	}
	control("start", rev, 409)
	rev, actions = inspect()
	if strings.Join(actions, ",") != "restart" {
		t.Fatal("stop offered without independent gateway mode", actions)
	}
	control("stop", rev, 409)
	write(service.systemPath(gatewayModePath), `{"format":1,"mode":"independent"}`)
	rev, actions = inspect()
	if strings.Join(actions, ",") != "restart,stop" {
		t.Fatal("running website controls missing", actions)
	}
	next := control("restart", rev, 200)
	newWorker, err := probe()
	if err != nil || newWorker == "" || newWorker == worker || first.MainPID == next.MainPID {
		t.Fatal("restart did not replace native master and serving worker", first, next, worker, newWorker, err)
	}
	const tuningPath = "/v1/runtimes/nginx/tuning"
	call := func(method, path string, body any, wanted int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		raw, _ := json.Marshal(body)
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(string(raw))).WithContext(ctx))
		if w.Code != wanted {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, wanted, w.Body)
		}
		return w.Body.Bytes()
	}
	readTuning := func() core.NginxTuningStatus {
		t.Helper()
		var current core.NginxTuningStatus
		if err := json.Unmarshal(call(http.MethodGet, tuningPath, nil, 200), &current); err != nil {
			t.Fatal(err)
		}
		return current
	}
	original, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	settings := readTuning()
	if settings.ListeningWorkers != 1 || settings.Settings.Connections != 32 || settings.Revision == "" {
		t.Fatal("initial native worker settings mismatch", settings)
	}
	request := core.NginxTuningRequest{
		ExpectedRevision: settings.Revision, Settings: core.NginxWorkerSettings{Processes: "2", Connections: 64},
	}
	var tuning core.NginxTuningResult
	if err := json.Unmarshal(call(http.MethodPost, tuningPath, request, 200), &tuning); err != nil ||
		tuning.Status.Settings != request.Settings || tuning.Status.ListeningWorkers != 2 || tuning.PreviousRevision != settings.Revision ||
		tuning.Status.Revision == settings.Revision || !core.ValidID(tuning.BackupID) {
		t.Fatal("native tuning receipt did not confirm exactly two listening workers", tuning, err)
	}
	if got, err := probe(); err != nil || got == newWorker {
		t.Fatal("native request did not reach the new worker generation", got, err)
	}
	call(http.MethodPost, tuningPath, request, 409)
	txService := service.nginxTuningTransactionService()
	archived, err := txService.readWAFTransactionFile(filepath.Join(filepath.Dir(txService.wafPendingPath()), tuning.BackupID+".json"))
	if err != nil || archived.State != "committed" || string(archived.Changes[0].OldData) != string(original) {
		t.Fatal("committed configuration did not retain its independent backup", err)
	}

	// Emulate an interruption after file publication but before its receipt.
	previous := archived.Changes[0]
	pending := wafConfigChange{
		Path: previous.Path, OldExists: true, OldData: previous.NextData, OldOwner: previous.NextOwner, OldMode: previous.NextMode,
		NextExists: true, NextData: previous.OldData, NextOwner: previous.OldOwner, NextMode: previous.OldMode,
	}
	if _, err = txService.startWAFTransaction([]wafConfigChange{pending}); err != nil {
		t.Fatal(err)
	}
	if err = wafApplyChange(pending, true); err != nil {
		t.Fatal(err)
	}
	if !readTuning().RecoveryPending || service.nginxPendingGuardWithoutPanelAccess() == nil {
		t.Fatal("interrupted configuration did not block other shared writers")
	}
	call(http.MethodPost, tuningPath+"/recover", core.NginxTuningRecovery{Confirm: true}, 200)
	if recovered := readTuning(); recovered.Settings != request.Settings || recovered.ListeningWorkers != 2 || recovered.RecoveryPending {
		t.Fatal("native recovery did not restore the last working configuration", recovered)
	}
	t.Log("actual native Nginx selected two workers and retained the old configuration; interrupted candidate recovered")
	rev, _ = inspect()
	control("stop", rev, 200)
	if _, err := probe(); err == nil {
		t.Fatal("stopped site still accepts traffic")
	}
	if err := service.gatewayProcessCheck(ctx); err != nil {
		t.Fatal("independent gateway lost during website stop", err)
	}
	t.Log("actual private systemd units, HTTP request before and after restart, stopped listener and independent gateway")
}
