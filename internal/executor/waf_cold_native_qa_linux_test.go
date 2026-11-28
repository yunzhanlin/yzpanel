//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Explicit, once-only native source QA. The injected Command adapter maps the
// fixed product unit to this test's unique private unit; no production unit or
// configuration is mutated. The actual cold-control implementation is shared.
func TestNativeWAFColdMigrationAndRollback(t *testing.T) {
	if os.Getenv("PANEL_WAF_COLD_NATIVE_QA") == "" {
		t.Skip("requires explicit isolated native cold-migration QA")
	}
	host, _ := os.Hostname()
	gate := os.Getenv("PANEL_WAF_COLD_NATIVE_QA")
	const q = "/var/lib/panel-m333-qa"
	const engineID = "6b6ccd965ff50b0b8208b8a19ab814b1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || gate != "m381" && gate != "m382" {
		t.Fatal("unexpected native QA host or gate")
	}
	selfNS, selfErr := os.Readlink("/proc/self/ns/mnt")
	initNS, initErr := os.Readlink("/proc/1/ns/mnt")
	if selfErr != nil || initErr != nil || selfNS == "" || initNS == "" || selfNS == initNS {
		t.Fatal("native QA requires a private mount namespace")
	}
	for _, path := range wafQASourceProtectedRoots {
		out, err := exec.Command("/usr/bin/findmnt", "-n", "-o", "OPTIONS", "--target", path).Output()
		options := "," + strings.TrimSpace(string(out)) + ","
		if err != nil || !strings.Contains(options, ",ro,") || strings.Contains(options, ",rw,") {
			t.Fatal("managed root is not read-only", path, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	if err := verifyWAFEngineProgramContext(ctx, engineID); err != nil {
		t.Fatal(err)
	}
	engine, err := readWAFBuildRecord(engineID)
	if err != nil || engine.NginxReleaseID != "nginx-1.31.8" {
		t.Fatal("wrong fixed ready engine", err)
	}
	available := func() uint64 { data, _ := os.ReadFile("/proc/meminfo"); return memoryAvailable(data) }
	if available() < 800*nginxMemoryMiB {
		t.Fatal("native cold QA refused before starting: less than 800 MiB headroom")
	}
	sha := func(path string) string {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	if sha(engine.NginxBinary) != engine.NginxSHA || sha(filepath.Join(engine.Prefix, "nginx/ngx_http_modsecurity_module.so")) != engine.ModuleSHA || sha(filepath.Join(engine.Prefix, "lib/libmodsecurity.so.3.0.17")) != engine.LibrarySHA {
		t.Fatal("ready program/module/library changed")
	}
	path := filepath.Join(q, gate+"-native-cold-result.json")
	claim, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("original native QA already exists; do not replay", err)
	}
	claim.Close()
	root, err := os.MkdirTemp(q, gate+"-native-cold-")
	if err != nil {
		t.Fatal(err)
	}
	unit := "panel-" + gate + "-private-cold-" + filepath.Base(root)[len(gate+"-native-cold-"):] + ".service"
	report := map[string]any{"started_at": time.Now().UTC(), "stage": "preparing", "private_root": root, "private_unit": unit, "engine_job": engineID, "program_SHA256": engine.NginxSHA, "module_SHA256": engine.ModuleSHA, "library_SHA256": engine.LibrarySHA, "production_reload": false, "P0_passed": false}
	save := func() {
		data, _ := json.MarshalIndent(report, "", "  ")
		if err := os.WriteFile(path+".next", data, 0600); err != nil {
			t.Error(err)
			return
		}
		if err := os.Rename(path+".next", path); err != nil {
			t.Error(err)
		}
	}
	save()
	actualRun := func(ctx context.Context, command string, args ...string) (string, error) {
		data, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
		return string(data), err
	}
	var input struct {
		Protected map[string]json.RawMessage `json:"protected_files_before"`
		Files     map[string]json.RawMessage `json:"files"`
		Units     map[string]json.RawMessage `json:"protected_units"`
	}
	data, _ := os.ReadFile(filepath.Join(q, "m374-WAF-config660.json"))
	if json.Unmarshal(data, &input) != nil || len(input.Protected) != 322 || len(input.Units) != 16 {
		t.Fatal("protected source inventory missing")
	}
	beforeFiles := map[string]string{}
	beforeInfo := map[string]os.FileInfo{}
	for path := range input.Files {
		input.Protected[path] = nil
	}
	for name := range input.Protected {
		beforeFiles[name] = sha(name)
		beforeInfo[name], err = os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
	}
	beforeUnits := map[string]string{}
	for name := range input.Units {
		beforeUnits[name], err = actualRun(ctx, "/usr/bin/systemctl", "show", name, "--property=MainPID,ActiveState,ExecMainStartTimestampMonotonic")
		if err != nil || !strings.Contains(beforeUnits[name], "ActiveState=active\n") {
			t.Fatal("original service not active", name, err)
		}
	}
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		hits.Add(1)
		w.Write([]byte("m381-private-upstream"))
	}))
	defer backend.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	policy := defaultWAFBodyPolicy()
	policy.Mode, policy.BodyLimitKiB, policy.NonFileLimitKiB = "block", 128, 64
	legacy := make([]string, 8)
	scopes := make([]string, 8)
	servers := ""
	write := func(name, value string) {
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 8; i++ {
		tmp := filepath.Join(root, "body"+strconv.Itoa(i))
		if err := os.Mkdir(tmp, 0700); err != nil {
			t.Fatal(err)
		}
		legacy[i], err = renderWAFBodyRules(policy, filepath.Join(engine.Prefix, "source"), tmp)
		if err != nil {
			t.Fatal(err)
		}
		scopes[i], err = renderWAFBodyScopeRules(policy, filepath.Join(engine.Prefix, "source"), tmp)
		if err != nil {
			t.Fatal(err)
		}
		rules := filepath.Join(root, "rules"+strconv.Itoa(i)+".conf")
		write(rules, legacy[i])
		servers += fmt.Sprintf("server { listen %s; server_name m381-scope%d.localhost; modsecurity on; modsecurity_rules_file %s; location / { proxy_pass %s; } }\n", address, i, rules, backend.URL)
	}
	shared, err := renderWAFSharedBodyRules(filepath.Join(engine.Prefix, "source"))
	if err != nil {
		t.Fatal(err)
	}
	sharedPath, conf := filepath.Join(root, "shared.conf"), filepath.Join(root, "nginx.conf")
	oldMain := fmt.Sprintf("load_module %s/nginx/ngx_http_modsecurity_module.so;\nuser root; worker_processes 2;\npid %s/nginx.pid;\nerror_log %s/error.log notice;\nevents { worker_connections 64; }\nhttp { access_log off; proxy_buffering off; client_body_temp_path %s; modsecurity_metadata_log %s/metadata.log; map $server_name $panel_waf_site { default 0123456789abcdef0123456789abcdef; }\n%s}\n", engine.Prefix, root, root, root, root, servers)
	write(conf, oldMain)
	newMain := strings.Replace(oldMain, "http { access_log off;", "http { modsecurity off; modsecurity_rules_file "+sharedPath+"; access_log off;", 1)
	created := false
	stopMonitor := make(chan struct{})
	monitorDone := make(chan struct{})
	monitorStarted := false
	var samplesMu sync.Mutex
	samples := []map[string]any{}
	t.Cleanup(func() {
		close(stopMonitor)
		if monitorStarted {
			<-monitorDone
		}
		if created {
			cleanup, done := context.WithTimeout(context.Background(), 15*time.Second)
			defer done()
			actualRun(cleanup, "/usr/bin/systemctl", "--no-block", "stop", unit)
			actualRun(cleanup, "/usr/bin/systemctl", "kill", "--kill-who=all", "--signal=SIGKILL", unit)
			actualRun(cleanup, "/usr/bin/systemctl", "stop", unit)
			state, err := actualRun(cleanup, "/usr/bin/systemctl", "show", unit, "--property=MainPID", "--value")
			if err != nil || strings.TrimSpace(state) != "0" {
				t.Error("private cleanup not proven", state, err)
			}
			if out, err := actualRun(cleanup, "/usr/bin/systemctl", "disable", "--runtime", unit); err != nil {
				t.Error("owned runtime link cleanup failed", out, err)
			}
			actualRun(cleanup, "/usr/bin/systemctl", "daemon-reload")
			actualRun(cleanup, "/usr/bin/systemctl", "reset-failed", unit)
		}
		for name, want := range beforeFiles {
			after, err := os.Stat(name)
			beforeOwner, _ := fileOwnerForInfo(beforeInfo[name])
			var afterOwner *fileOwner
			if err == nil {
				afterOwner, err = fileOwnerForInfo(after)
			}
			if err != nil || beforeOwner == nil || afterOwner == nil || *beforeOwner != *afterOwner || !os.SameFile(beforeInfo[name], after) || beforeInfo[name].Mode() != after.Mode() || beforeInfo[name].ModTime() != after.ModTime() || sha(name) != want {
				t.Error("protected file changed", name, err)
			}
		}
		for name, want := range beforeUnits {
			got, err := actualRun(context.Background(), "/usr/bin/systemctl", "show", name, "--property=MainPID,ActiveState,ExecMainStartTimestampMonotonic")
			if err != nil || got != want {
				t.Error("protected master changed", name, err)
			}
		}
		samplesMu.Lock()
		report["samples"] = samples
		samplesMu.Unlock()
		report["protected_files"], report["protected_service_PIDs"] = len(beforeFiles), len(beforeUnits)
		report["passed"], report["finished_at"] = !t.Failed(), time.Now().UTC()
		save()
	})
	// Keep the private unit across stop/start, just like the persistent product
	// unit. A transient systemd-run unit could be garbage-collected at stop and
	// would test a missing-unit artefact instead of the migration implementation.
	unitFile := filepath.Join(root, unit)
	write(unitFile, fmt.Sprintf("[Unit]\nDescription=M381 private native cold WAF migration\n[Service]\nType=forking\nPIDFile=%s/nginx.pid\nExecStart=%s -p %s/ -c %s\nMemoryMax=640M\nMemoryHigh=600M\nMemorySwapMax=0\nCPUQuota=100%%\nTasksMax=32\nTimeoutStartSec=100\nTimeoutStopSec=5\nRuntimeMaxSec=600\nKillSignal=SIGQUIT\nKillMode=mixed\nProtectSystem=strict\nReadWritePaths=%s\nReadOnlyPaths=/etc/panel /etc/nginx /opt/panel /srv/panel /var/lib/panel /var/lib/panel-executor\n", root, engine.NginxBinary, root, conf, root))
	load, err := actualRun(ctx, "/usr/bin/systemctl", "show", unit, "--property=LoadState", "--value")
	if err != nil || strings.TrimSpace(load) != "not-found" {
		t.Fatal("private unit name already claimed", load, err)
	}
	created = true // The unique name is owned even if a manager reply is lost.
	if out, err := actualRun(ctx, "/usr/bin/systemctl", "link", "--runtime", unitFile); err != nil {
		t.Fatal("private runtime unit link", out, err)
	}
	if out, err := actualRun(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		t.Fatal(out, err)
	}
	if out, err := actualRun(ctx, "/usr/bin/systemctl", "start", unit); err != nil {
		t.Fatal("private original start", out, err)
	}
	monitorStarted = true
	go func() {
		defer close(monitorDone)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopMonitor:
				return
			case <-tick.C:
				row := map[string]any{"at": time.Now().UTC(), "available": available()}
				for _, name := range []string{"memory.current", "memory.peak", "memory.events"} {
					value, _ := os.ReadFile(filepath.Join("/sys/fs/cgroup/system.slice", unit, name))
					row[name] = strings.TrimSpace(string(value))
				}
				samplesMu.Lock()
				samples = append(samples, row)
				samplesMu.Unlock()
				if row["available"].(uint64) < 192*nginxMemoryMiB {
					t.Error("private native host low-memory guard triggered")
					cancel()
					return
				}
			}
		}
	}()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	defer client.CloseIdleConnections()
	requests := 0
	probe := func() {
		for i := 0; i < 8; i++ {
			for _, tc := range []struct {
				body string
				want int
			}{{"term=ordinary", 200}, {"term=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", 403}} {
				prior := hits.Load()
				req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+address+"/", strings.NewReader(tc.body))
				req.Host = fmt.Sprintf("m381-scope%d.localhost", i)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
				res.Body.Close()
				wantDelta := int64(0)
				if tc.want == 200 {
					wantDelta = 1
				}
				if err != nil || res.StatusCode != tc.want || hits.Load()-prior != wantDelta || tc.want == 200 && !bytes.Equal(body, []byte("m381-private-upstream")) {
					t.Fatal("actual body enforcement failed", i, tc.want, res.StatusCode, err)
				}
				requests++
			}
		}
		report["requests"] = requests
		save()
	}
	commands := []string{}
	run := func(ctx context.Context, command string, args ...string) (string, error) {
		if command != "/usr/bin/systemctl" {
			return "", fmt.Errorf("unexpected cold command %s", command)
		}
		copy := append([]string(nil), args...)
		found := false
		for i := range copy {
			if copy[i] == "nginx" {
				copy[i], found = unit, true
			}
		}
		if !found {
			return "", fmt.Errorf("cold control lacks its fixed unit")
		}
		if args[0] != "show" {
			commands = append(commands, strings.Join(args, " "))
			report["cold_commands"] = commands
			save()
		}
		return actualRun(ctx, command, copy...)
	}
	probe()
	report["actual_unit_limits"], _ = actualRun(ctx, "/usr/bin/systemctl", "show", unit, "--property=MainPID,MemoryMax,MemoryHigh,MemorySwapMax,CPUQuotaPerSecUSec,KillSignal,KillMode")
	for i := 0; i < 8; i++ {
		write(filepath.Join(root, "rules"+strconv.Itoa(i)+".conf"), scopes[i])
	}
	write(sharedPath, shared)
	write(conf, newMain)
	if out, err := actualRun(ctx, engine.NginxBinary, "-p", root+"/", "-t", "-c", conf); err != nil {
		t.Fatal("shared candidate validation", out, err)
	}
	report["stage"] = "cold_migrate_original_eight_scopes"
	save()
	if err := restartNginxCold(ctx, run); err != nil {
		t.Fatal(err)
	}
	probe()
	for i := 0; i < 4; i++ {
		pidText, _ := actualRun(ctx, "/usr/bin/systemctl", "show", unit, "--property=MainPID", "--value")
		pid := strings.TrimSpace(pidText)
		old, _ := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
		if out, err := actualRun(ctx, engine.NginxBinary, "-p", root+"/", "-t", "-c", conf); err != nil {
			t.Fatal("shared reload prevalidation", out, err)
		}
		if out, err := actualRun(ctx, "/usr/bin/systemctl", "kill", "--kill-who=main", "--signal=SIGHUP", unit); err != nil {
			t.Fatal(out, err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for {
			children, _ := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
			allNew := len(strings.Fields(string(children))) == 2
			for _, id := range strings.Fields(string(old)) {
				for _, next := range strings.Fields(string(children)) {
					allNew = allNew && id != next
				}
			}
			if allNew {
				break
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatal("shared work generation did not hand off")
			}
			time.Sleep(100 * time.Millisecond)
		}
		probe()
		report["shared_HUP_handoffs"] = i + 1
		save()
	}
	report["stage"] = "cold_restore_original_format"
	save()
	for i := 0; i < 8; i++ {
		write(filepath.Join(root, "rules"+strconv.Itoa(i)+".conf"), legacy[i])
	}
	write(conf, oldMain)
	if err := os.Remove(sharedPath); err != nil {
		t.Fatal(err)
	}
	if gate == "m382" {
		report["stage"] = "private_producer_death_after_pause"
		save()
		child := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestNativeWAFColdProducerDiesAfterPause$")
		child.Env = append(os.Environ(), "PANEL_WAF_COLD_CHILD_UNIT="+unit)
		output, err := child.CombinedOutput()
		var died bool
		if child.ProcessState != nil {
			if status, ok := child.ProcessState.Sys().(syscall.WaitStatus); ok {
				died = status.Signaled() && status.Signal() == syscall.SIGKILL
			}
		}
		if err == nil || !died {
			t.Fatal("private producer did not die after the pause", err, string(output))
		}
		pidText, err := actualRun(ctx, "/usr/bin/systemctl", "show", unit, "--property=MainPID", "--value")
		if err != nil {
			t.Fatal(err)
		}
		pid := strings.TrimSpace(pidText)
		children, err := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
		if err != nil || len(strings.Fields(string(children))) != 2 {
			t.Fatal("orphaned private worker identities missing", err)
		}
		for _, member := range append(strings.Fields(string(children)), pid) {
			deadline := time.Now().Add(3 * time.Second)
			for {
				status, err := os.ReadFile("/proc/" + member + "/status")
				if err != nil {
					t.Fatal("orphaned private process disappeared", member, err)
				}
				if bytes.Contains(status, []byte("State:\tT (stopped)\n")) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("private pause not proven for the complete group", member)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		report["private_producer_SIGKILL_after_pause"] = true
		report["private_master_and_two_workers_orphaned_stopped"] = true
		report["private_producer_output"] = string(output)
		save()
	}
	// The original format is validated by the newly starting private master,
	// after shared processes have been stopped, avoiding another large parser.
	if err := restartNginxCold(ctx, run); err != nil {
		t.Fatal(err)
	}
	probe()
	if requests != 112 {
		t.Fatal("missing native request coverage", requests)
	}
	report["stage"] = "native_cold_migration_and_rollback_complete"
	save()
}

func TestNativeWAFColdProducerDiesAfterPause(t *testing.T) {
	unit := os.Getenv("PANEL_WAF_COLD_CHILD_UNIT")
	if unit == "" {
		t.Skip("only the owned m382 native parent invokes this child")
	}
	host, _ := os.Hostname()
	const q = "/var/lib/panel-m333-qa"
	path := filepath.Join(q, "m382-native-cold-result.json")
	if host != "lima-panel-merged627-m333-debian12" || os.Geteuid() != 0 || os.Getenv("PANEL_WAF_COLD_NATIVE_QA") != "m382" || ownedRuntimePath(path, false) != nil {
		t.Fatal("unknown native child scope")
	}
	data, err := os.ReadFile(path)
	var parent struct {
		Unit  string `json:"private_unit"`
		Root  string `json:"private_root"`
		Stage string `json:"stage"`
	}
	if err != nil || json.Unmarshal(data, &parent) != nil || parent.Stage != "private_producer_death_after_pause" || parent.Unit != unit || !strings.HasPrefix(parent.Root, q+"/m382-native-cold-") || unit != "panel-m382-private-cold-"+strings.TrimPrefix(filepath.Base(parent.Root), "m382-native-cold-")+".service" {
		t.Fatal("private child is not bound to the exact parent unit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = restartNginxCold(ctx, func(ctx context.Context, command string, args ...string) (string, error) {
		if command != "/usr/bin/systemctl" {
			return "", fmt.Errorf("unexpected child command")
		}
		copy := append([]string(nil), args...)
		found := false
		for i := range copy {
			if copy[i] == "nginx" {
				copy[i], found = unit, true
			}
		}
		if !found {
			return "", fmt.Errorf("child command lacks the fixed private unit")
		}
		output, err := exec.CommandContext(ctx, command, copy...).CombinedOutput()
		if err == nil && strings.Join(args, " ") == "kill --kill-who=all --signal=SIGSTOP nginx" {
			t.Log("owned complete group paused; killing only this private producer")
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			t.Fatal("private producer SIGKILL did not terminate")
		}
		return string(output), err
	})
	t.Fatal("private child did not reach the intended interruption", err)
}
