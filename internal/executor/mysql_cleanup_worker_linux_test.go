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

func TestMySQLCleanupWorkerClosedUnitIdentity(t *testing.T) {
	stage, worker := strings.Repeat("a", 32), strings.Repeat("b", 32)
	good := mysqlCleanupUnit(stage, worker)
	a, b, ok := parseMySQLCleanupUnit(good)
	if !ok || a != stage || b != worker {
		t.Fatal("fixed identity rejected")
	}
	for _, s := range []string{good + ".extra", "../" + good, strings.Replace(good, stage, stage[:31], 1), "panel-mysql-cleanup-" + stage + ".service", strings.Replace(good, worker, worker+"-x", 1)} {
		if _, _, ok := parseMySQLCleanupUnit(s); ok {
			t.Fatal("unbound unit accepted", s)
		}
	}
	p := map[string]string{}
	for _, s := range mysqlCleanupProperties() {
		k, v, ok := strings.Cut(s, "=")
		if !ok || p[k] != "" {
			t.Fatal("duplicate property")
		}
		p[k] = v
	}
	for k, w := range map[string]string{"MemoryMax": "256M", "MemoryHigh": "192M", "MemorySwapMax": "0", "CPUQuota": "100%", "TasksMax": "64", "User": "root", "CapabilityBoundingSet": "CAP_DAC_OVERRIDE CAP_FOWNER", "NoNewPrivileges": "yes", "PrivateNetwork": "yes", "ProtectSystem": "strict", "ReadOnlyPaths": "/var/lib/panel-executor", "ReadWritePaths": "/var/lib/private /var/lib /var/lib/panel-executor/mysql-rehearsals", "Restart": "no", "RestrictSUIDSGID": "no", "NoExecPaths": "/var/lib /var/lib/private /var/lib/panel-executor/mysql-rehearsals"} {
		if p[k] != w {
			t.Fatal(k, p[k])
		}
	}
}

func TestMySQLCleanupWorkerReceiptsBoundToOriginalStop(t *testing.T) {
	_, _, in, _, dir := rehearsalCleanupFixture(t)
	rec, e := readMySQLRehearsalRecord(dir)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "record.json"))
	c := mysqlCleanupController{Format: 1, StageID: in.AttemptID, Binding: rec.Binding, RecordSHA: core.Hash(string(raw)), Program: "/opt/panel/qa/panel-executor-test", ProgramSHA: strings.Repeat("a", 64), Attempts: []mysqlCleanupAttempt{{ID: core.ID(), CreatedAt: core.Now()}}}
	save := func() {
		t.Helper()
		if e := writeJSON(filepath.Join(dir, "cleanup-worker.json"), c); e != nil {
			t.Fatal(e)
		}
	}
	save()
	if _, e = readMySQLCleanupController(dir, rec); e != nil {
		t.Fatal(e)
	}
	old := c.Attempts[0].ID
	r := mysqlCleanupWorkerReceipt{Format: 1, StageID: c.StageID, WorkerID: old, InputSHA: mysqlCleanupInputSHA(c, old), State: "running", PID: 123, StartTicks: 55, InvocationID: core.ID(), StartedAt: core.Now()}
	if e = writeJSON(filepath.Join(dir, cleanupWorkerFile(old)), r); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(dir, cleanupWorkerFile(old)))
	c.Attempts = append(c.Attempts, mysqlCleanupAttempt{ID: core.ID(), CreatedAt: core.Now()})
	save()
	if _, e = readMySQLCleanupReceipt(dir, c, old); e != nil {
		t.Fatal("new attempt erased old binding", e)
	}
	after, _ := os.ReadFile(filepath.Join(dir, cleanupWorkerFile(old)))
	if string(before) != string(after) {
		t.Fatal("old receipt rewritten")
	}
	c.Attempts[1].ID = old
	save()
	if _, e = readMySQLCleanupController(dir, rec); e == nil {
		t.Fatal("duplicate worker accepted")
	}
	c.Attempts = c.Attempts[:1]
	c.RecordSHA = strings.Repeat("b", 64)
	save()
	if _, e = readMySQLCleanupController(dir, rec); e == nil {
		t.Fatal("different stop record accepted")
	}
	c.RecordSHA = core.Hash(string(raw))
	c.Program = "/opt/panel/../other"
	save()
	if _, e = readMySQLCleanupController(dir, rec); e == nil {
		t.Fatal("noncanonical executable accepted")
	}
	c.Program = "/opt/panel/qa/panel-executor-test"
	r.InputSHA = strings.Repeat("0", 64)
	if e = writeJSON(filepath.Join(dir, cleanupWorkerFile(old)), r); e != nil {
		t.Fatal(e)
	}
	if _, e = readMySQLCleanupReceipt(dir, c, old); e == nil {
		t.Fatal("forged receipt binding accepted")
	}
}

// Opt-in source-component QA, using the actual fixed native paths and the real
// source CLI on one explicitly owned empty Debian12 VM. No public failpoint.
func TestMySQLCleanupWorkerActualCLIInterruptedResume(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_WORKER_QA") != "m399-owned-debian12-v7" {
		t.Skip("explicit own cleanup worker VM required")
	}
	host, _ := os.Hostname()
	q := "/var/lib/panel-m399-qa"
	if os.Geteuid() != 0 || host != "lima-panel-cleanup-m399-debian12" {
		t.Fatal("unbound QA host")
	}
	result := q + "/m399-native-worker-v7-result.json"
	if _, e := os.Lstat(result); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("original producer already exists; no replay")
	}
	report := map[string]any{"started_at": core.Now(), "source_component_only": true, "installed_panel_tested": false, "normal_restore_tested": false}
	persist := func() {
		t.Helper()
		if e := writeJSON(result, report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	ctx, cancel := context.WithTimeout(t.Context(), 350*time.Second)
	defer cancel()
	var source struct {
		Cases  []actualMySQLBackupCase `json:"cases"`
		Passed bool                    `json:"passed"`
	}
	raw, e := os.ReadFile(q + "/m395-original-result.json")
	if e != nil || json.Unmarshal(raw, &source) != nil || !source.Passed {
		t.Fatal("original archive report", e)
	}
	var servers []struct {
		Server core.DatabaseServer `json:"server"`
	}
	raw, e = os.ReadFile(q + "/m395-original-sources.json")
	if e != nil || json.Unmarshal(raw, &servers) != nil {
		t.Fatal(e)
	}
	var in mysqlRehearsalRequest
	for _, c := range source.Cases {
		if c.ReleaseID == "mysql-8.4.11" && c.Mode == core.MySQLSnapshotReadLock {
			in.Database, in.Backup = c.Database, c.Backup
			for _, s := range servers {
				if s.Server.ID == c.Backup.ServerID {
					in.Server = s.Server
				}
			}
		}
	}
	in.JobID, in.AttemptID = core.ID(), core.ID()
	if mysqlRehearsalContract(in) != nil {
		t.Fatal("missing actual archive input")
	}
	// Original setup failures and the v1 helper's native seccomp failure remain
	// immutable evidence. Stop only the exact new fixture stages. The failed v1
	// helper is NOT retried with altered code or a rewritten controller.
	previousIDs := []string{}
	for i, statusCode := range []string{"226", "203", "203"} {
		var prior struct {
			Request mysqlRehearsalRequest `json:"request"`
			Passed  bool                  `json:"passed"`
		}
		data, e := os.ReadFile(fmt.Sprintf("%s/m399-native-worker-v%d-result.json", q, i+1))
		if e != nil || json.Unmarshal(data, &prior) != nil || prior.Passed {
			t.Fatal("original setup failure missing", e)
		}
		p, e := planMySQLRehearsal(prior.Request)
		if e != nil {
			t.Fatal(e)
		}
		props, e := mysqlRehearsalProperties(ctx, p)
		if e != nil || props["ActiveState"] != "failed" || props["MainPID"] != "0" || props["ControlPID"] != "0" {
			t.Fatal("old setup failure no longer quiescent", e)
		}
		status, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "-p", "ExecStartPre", "--value").Output()
		if e != nil || !strings.Contains(string(status), "status="+statusCode) {
			t.Fatal("original setup failure changed", e)
		}
		if e = stopMySQLRehearsalAt(ctx, mysqlRehearsals, prior.Request); e != nil {
			t.Fatal(e)
		}
		previousIDs = append(previousIDs, prior.Request.AttemptID)
	}
	nativeHistory := []map[string]any{}
	for _, version := range []int{4, 5} {
		var failed struct {
			Request mysqlRehearsalRequest `json:"request"`
			Passed  bool                  `json:"passed"`
		}
		data, e := os.ReadFile(fmt.Sprintf("%s/m399-native-worker-v%d-result.json", q, version))
		if e != nil || json.Unmarshal(data, &failed) != nil || failed.Passed {
			t.Fatal("original native failure missing", e)
		}
		oldDir := filepath.Join(mysqlRehearsals, failed.Request.AttemptID)
		oldRec, e := readMySQLRehearsalRecord(oldDir)
		if e != nil || oldRec.Phase != "stopped" || oldRec.StateIdentity == nil {
			t.Fatal("old cleanup state unbound", e)
		}
		oldController, e := readMySQLCleanupController(oldDir, oldRec)
		if e != nil || len(oldController.Attempts) != 1 || oldController.Program != fmt.Sprintf("/opt/panel/qa/panel-executor-m399-v%d", version-3) {
			t.Fatal("old worker intent changed", e)
		}
		oldID := oldController.Attempts[0].ID
		previousReceipt, e := readMySQLCleanupReceipt(oldDir, *oldController, oldID)
		if e != nil || (version == 4 && (previousReceipt.State != "failed" || !strings.Contains(previousReceipt.Error, "function not implemented"))) || (version == 5 && previousReceipt.State != "dispatching") {
			t.Fatal("old actual failure not retained", e)
		}
		oldControllerRaw, _ := os.ReadFile(filepath.Join(oldDir, "cleanup-worker.json"))
		oldReceiptRaw, _ := os.ReadFile(filepath.Join(oldDir, cleanupWorkerFile(oldID)))
		oldRecordRaw, _ := os.ReadFile(filepath.Join(oldDir, "record.json"))
		oldUnit := mysqlCleanupUnit(failed.Request.AttemptID, oldID)
		actual, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", oldUnit, "-p", "ActiveState,MainPID,ControlPID,Result,ExecMainStatus").Output()
		if e != nil || !strings.Contains(string(actual), "ActiveState=failed") || !strings.Contains(string(actual), "MainPID=0\n") || !strings.Contains(string(actual), "ControlPID=0\n") {
			t.Fatal("old failed helper not quiescent", e)
		}
		if empty, e := mysqlRehearsalCgroupEmpty(ctx, mysqlRehearsalPlan{Unit: oldUnit}); e != nil || !empty {
			t.Fatal("old failed worker has descendants", e)
		}
		// Explicit QA-only fallback to the already tested M398 cleanup component.
		// No production CLI path or controller/program-binding escape is added.
		previousMarker, e := cleanupMySQLRehearsalAt(ctx, mysqlRehearsals, failed.Request, nil)
		if e != nil || previousMarker.Phase != "completed" {
			t.Fatal("original owned sandbox failure could not be safely cleaned", e)
		}
		for name, before := range map[string][]byte{"cleanup-worker.json": oldControllerRaw, cleanupWorkerFile(oldID): oldReceiptRaw, "record.json": oldRecordRaw} {
			after, _ := os.ReadFile(filepath.Join(oldDir, name))
			if string(after) != string(before) {
				t.Fatal("old sandbox failure rewritten", name)
			}
		}
		nativeHistory = append(nativeHistory, map[string]any{"stage_id": failed.Request.AttemptID, "old_worker_id": oldID, "old_receipt_sha256": core.Hash(string(oldReceiptRaw)), "old_program_retried": false, "production_fallback_added": false, "phase": previousMarker.Phase})
	}
	report["prior_native_failures_QA_component_cleanup"] = nativeHistory
	var priorSuccess struct {
		Request mysqlRehearsalRequest `json:"request"`
		StopSHA string                `json:"original_stopped_record_sha256"`
	}
	priorRaw, e := os.ReadFile(q + "/m399-native-worker-v6-result.json")
	if e != nil || json.Unmarshal(priorRaw, &priorSuccess) != nil {
		t.Fatal("original v6 race proof missing", e)
	}
	priorStatus, e := InspectMySQLRehearsalCleanup(ctx, priorSuccess.Request.AttemptID)
	if e != nil || !priorStatus.Committed || priorStatus.WorkerState != "succeeded" {
		t.Fatal("prior actually completed cleanup not independently confirmed", e, priorStatus)
	}
	priorRecord, e := os.ReadFile(filepath.Join(mysqlRehearsals, priorSuccess.Request.AttemptID, "record.json"))
	if e != nil || core.Hash(string(priorRecord)) != priorSuccess.StopSHA {
		t.Fatal("prior stop record changed", e)
	}
	report["prior_v6_status_race_terminal_read_only"] = priorStatus
	history, e := readMySQLRehearsalRegistry(mysqlRehearsals)
	if e != nil || len(history) != 6 {
		t.Fatal("unexpected prior history", e)
	}
	for _, h := range history {
		if h.Phase != "stopped" {
			t.Fatal("old stage not stopped")
		}
	}
	report["prior_setup_failures_retained"] = previousIDs
	deny := "/run/panel-mysql-" + in.Server.ID
	info, e := os.Lstat(deny)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("deny-only fixture directory changed", e)
	}
	report["deny_only_fixture_directory"] = deny
	report["request"] = in
	persist()
	rec, e := importMySQLRehearsalAt(ctx, mysqlRehearsals, mysqlBackups, in)
	report["validated_record"] = rec
	persist()
	if e != nil {
		t.Fatal(e)
	}
	if rec.Phase != "validated" || rec.Validation == nil || rec.StateIdentity == nil {
		t.Fatal("no real SQL and state owner proof")
	}
	if e = stopMySQLRehearsalAt(ctx, mysqlRehearsals, in); e != nil {
		t.Fatal(e)
	}
	p, _ := planMySQLRehearsal(in)
	dir := filepath.Join(mysqlRehearsals, in.AttemptID)
	rec, e = readMySQLRehearsalRecord(dir)
	if e != nil {
		t.Fatal(e)
	}
	record, _ := os.ReadFile(filepath.Join(dir, "record.json"))
	report["original_stopped_record_sha256"] = core.Hash(string(record))
	state := filepath.Join("/var/lib/private", p.Name)
	pin := rec.StateIdentity.State
	// Ordinary owned scratch files give the external observer a measurable delete
	// window. They are not SQL changes or an executor fault-injection interface.
	scratch := filepath.Join(state, "qa-worker-delete-window")
	if e = os.Mkdir(scratch, 0700); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 8192; i++ {
		name := filepath.Join(scratch, fmt.Sprintf("%04d.dat", i))
		if e = os.WriteFile(name, []byte(fmt.Sprintf("owned worker QA %d\n", i)), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.Chown(name, int(pin.UID), int(pin.GID)); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Chown(scratch, int(pin.UID), int(pin.GID)); e != nil {
		t.Fatal(e)
	}
	cli := "/opt/panel/qa/panel-executor-m399-v4"
	call := func(flag string) (MySQLCleanupStatus, error) {
		cmd := exec.CommandContext(ctx, cli, flag, in.AttemptID)
		out, e := cmd.CombinedOutput()
		var s MySQLCleanupStatus
		if e == nil {
			e = json.Unmarshal(out, &s)
		}
		if e != nil {
			return s, fmt.Errorf("%s: %w %s", flag, e, out)
		}
		return s, nil
	}
	initial, e := call("--start-mysql-rehearsal-cleanup")
	report["first_start"] = initial
	persist()
	if e != nil {
		t.Fatal(e)
	}
	c, e := readMySQLCleanupController(dir, rec)
	if e != nil || len(c.Attempts) != 1 {
		t.Fatal("missing original worker intent", e)
	}
	first := c.Attempts[0].ID
	unit := mysqlCleanupUnit(in.AttemptID, first)
	deadline := time.Now().Add(70 * time.Second)
	killed := false
	var runningReceipt *mysqlCleanupWorkerReceipt
	for time.Now().Before(deadline) {
		r, er := readMySQLCleanupReceipt(dir, *c, first)
		if er == nil && r.State == "running" {
			runningReceipt = r
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if runningReceipt == nil {
		t.Fatal("no live worker identity")
	}

	for time.Now().Before(deadline) {
		raw, e := rehearsalPrivateBytes(dir, "cleanup.json", 16<<20)
		var marker struct {
			Phase string `json:"phase"`
		}
		_, firstEntryErr := os.Lstat(filepath.Join("/var/lib/private", p.Name+".retiring", "qa-worker-delete-window", "0000.dat"))
		if e == nil && json.Unmarshal(raw, &marker) == nil && marker.Phase == "removing" && errors.Is(firstEntryErr, os.ErrNotExist) {
			r := runningReceipt
			ticks, e := moduleProcessStart("/proc", r.PID)
			if e != nil || ticks != r.StartTicks {
				t.Fatal("worker identity changed", e)
			}
			if e = syscall.Kill(r.PID, syscall.SIGSTOP); e != nil {
				t.Fatal(e)
			}
			var proc []byte
			for until := time.Now().Add(time.Second); time.Now().Before(until); {
				proc, e = os.ReadFile(fmt.Sprintf("/proc/%d/status", r.PID))
				if e != nil || strings.Contains(string(proc), "State:\tT") {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if e != nil || !strings.Contains(string(proc), "State:\tT") {
				t.Fatal("worker did not stop", e)
			}
			props, e := observeMySQLCleanupUnit(ctx, *c, first)
			if e != nil || props["MainPID"] != fmt.Sprint(r.PID) {
				t.Fatal("stopped unit identity changed", e)
			}
			actualMarker, e := rehearsalPrivateBytes(dir, "cleanup.json", 16<<20)
			if e != nil {
				t.Fatal(e)
			}
			var actualPhase struct {
				Phase string `json:"phase"`
			}
			if json.Unmarshal(actualMarker, &actualPhase) != nil || actualPhase.Phase == "completed" {
				t.Fatal("cleanup committed before external kill")
			}
			report["actual_cleanup_phase_while_T"] = actualPhase.Phase
			raw = actualMarker
			report["killed_worker_receipt"] = r
			report["live_unit_properties"] = props
			report["actual_process_status"] = string(proc)
			report["marker_before_kill_sha256"] = core.Hash(string(raw))
			persist()
			if e = syscall.Kill(r.PID, syscall.SIGKILL); e != nil {
				t.Fatal(e)
			}
			killed = true
			break
		}
		props, e := observeMySQLCleanupUnit(ctx, *c, first)
		if e != nil {
			t.Fatal(e)
		}
		if props["ActiveState"] == "failed" {
			log, _ := exec.CommandContext(ctx, "/usr/bin/journalctl", "-u", unit, "--no-pager", "-n", "30").CombinedOutput()
			report["original_failed_worker_journal"] = string(log)
			persist()
			t.Fatal("original worker failed before kill window", props["ExecMainStatus"])
		}
		if marker.Phase == "completed" {
			t.Fatal("worker completed before external kill; no false interruption proof")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !killed {
		t.Fatal("no real removal kill observed")
	}
	var interrupted MySQLCleanupStatus
	for time.Now().Before(deadline) {
		interrupted, e = call("--inspect-mysql-rehearsal-cleanup")
		if e != nil {
			t.Fatal(e)
		}
		if interrupted.State == "interrupted" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if interrupted.State != "interrupted" || interrupted.WorkerID != first || interrupted.ExitStatus != "9" {
		t.Fatal("original failure not retained", interrupted)
	}
	report["interrupted"] = interrupted
	persist()
	controllerBefore, _ := os.ReadFile(filepath.Join(dir, "cleanup-worker.json"))
	oldReceipt, _ := os.ReadFile(filepath.Join(dir, cleanupWorkerFile(first)))
	again, e := call("--start-mysql-rehearsal-cleanup")
	if e != nil || again.WorkerID != first || again.State != "interrupted" {
		t.Fatal("start replayed interrupted intent", again, e)
	}
	controllerAgain, _ := os.ReadFile(filepath.Join(dir, "cleanup-worker.json"))
	if string(controllerAgain) != string(controllerBefore) {
		t.Fatal("ordinary start changed durable worker history")
	}
	next, e := call("--resume-mysql-rehearsal-cleanup")
	report["explicit_resume"] = next
	persist()
	if e != nil || next.WorkerID == first {
		t.Fatal("explicit resume not distinct", next, e)
	}
	second := next.WorkerID
	deadline = time.Now().Add(100 * time.Second)
	var final MySQLCleanupStatus
	for time.Now().Before(deadline) {
		final, e = call("--inspect-mysql-rehearsal-cleanup")
		if e != nil {
			t.Fatal(e)
		}
		if final.Committed && final.WorkerState == "succeeded" && final.ActiveState != "active" {
			break
		}
		if final.State == "interrupted" && (final.WorkerState == "failed" || final.ActiveState == "failed") {
			t.Fatal("resumed worker failed", final)
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !final.Committed || final.WorkerState != "succeeded" || final.WorkerID != second {
		t.Fatal("cleanup not confirmed", final)
	}
	report["final"] = final
	c, e = readMySQLCleanupController(dir, rec)
	if e != nil || len(c.Attempts) != 2 || c.Attempts[0].ID != first {
		t.Fatal("old attempt overwritten", e)
	}
	same, _ := os.ReadFile(filepath.Join(dir, cleanupWorkerFile(first)))
	if string(same) != string(oldReceipt) {
		t.Fatal("old failure receipt rewritten")
	}
	same, _ = os.ReadFile(filepath.Join(dir, "record.json"))
	if string(same) != string(record) {
		t.Fatal("original stopped record rewritten")
	}
	marker, e := readMySQLRehearsalCleanup(dir, rec)
	if e != nil || marker.Phase != "completed" {
		t.Fatal(e)
	}
	if e = validateMySQLRehearsalCleanupAbsent(mysqlRehearsalNativeFS(), p, dir, *marker); e != nil {
		t.Fatal(e)
	}
	refs, e := mysqlRehearsalReferencesAt(ctx, mysqlRehearsals, in.Server.ReleaseID)
	if e != nil || len(refs) != 0 {
		t.Fatal("completed cleanup held runtime or lost process", refs, e)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "cleanup-worker.json"))
	done, e := call("--start-mysql-rehearsal-cleanup")
	after, _ := os.ReadFile(filepath.Join(dir, "cleanup-worker.json"))
	if e != nil || !done.Committed || string(before) != string(after) {
		t.Fatal("completed start mutated history", e)
	}
	cmd := exec.CommandContext(ctx, cli, "--mysql-rehearsal-cleanup-worker", in.AttemptID+":"+first)
	if e = cmd.Run(); e == nil {
		t.Fatal("old worker accepted outside unit")
	}
	for _, args := range [][]string{{"--start-mysql-rehearsal-cleanup", "../bad"}, {"--inspect-mysql-rehearsal-cleanup", in.AttemptID, "--socket", "/tmp/foreign"}, {"--start-mysql-rehearsal-cleanup", in.AttemptID, "extra"}} {
		if exec.CommandContext(ctx, cli, args...).Run() == nil {
			t.Fatal("CLI extra identity or path accepted", args)
		}
	}
	report["cleanup_tree_entries"] = len(marker.Tree)
	report["actual_external_SIGSTOP_SIGKILL"] = true
	report["old_attempt_retained"] = true
	report["same_cleanup_manifest_resumed"] = true
	report["completed_replay_read_only"] = true
	report["runtime_references_released"] = true
	persist()
}
