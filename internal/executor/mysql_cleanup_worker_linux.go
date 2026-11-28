//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type mysqlCleanupAttempt struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
}
type mysqlCleanupController struct {
	Format     int                   `json:"format"`
	StageID    string                `json:"stage_id"`
	Binding    string                `json:"binding"`
	RecordSHA  string                `json:"record_sha256"`
	Program    string                `json:"program"`
	ProgramSHA string                `json:"program_sha256"`
	Attempts   []mysqlCleanupAttempt `json:"attempts"`
}
type mysqlCleanupWorkerReceipt struct {
	Format       int    `json:"format"`
	StageID      string `json:"stage_id"`
	WorkerID     string `json:"worker_id"`
	InputSHA     string `json:"input_sha256"`
	State        string `json:"state"`
	PID          int    `json:"pid,omitempty"`
	StartTicks   uint64 `json:"start_ticks,omitempty"`
	InvocationID string `json:"invocation_id,omitempty"`
	StartedAt    string `json:"started_at,omitempty"`
	FinishedAt   string `json:"finished_at,omitempty"`
	CleanupSHA   string `json:"cleanup_sha256,omitempty"`
	Error        string `json:"error,omitempty"`
}
type MySQLCleanupStatus struct {
	AttemptID    string `json:"attempt_id"`
	WorkerID     string `json:"worker_id,omitempty"`
	Unit         string `json:"unit,omitempty"`
	State        string `json:"state"`
	WorkerState  string `json:"worker_state,omitempty"`
	CleanupPhase string `json:"cleanup_phase,omitempty"`
	Committed    bool   `json:"committed"`
	ActiveState  string `json:"active_state,omitempty"`
	Result       string `json:"result,omitempty"`
	ExitStatus   string `json:"exit_status,omitempty"`
}

var mysqlCleanupProgramPath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

func mysqlCleanupUnit(stage, worker string) string {
	return "panel-mysql-cleanup-" + stage + "-" + worker + ".service"
}
func parseMySQLCleanupUnit(unit string) (string, string, bool) {
	v := strings.Split(strings.TrimSuffix(strings.TrimPrefix(unit, "panel-mysql-cleanup-"), ".service"), "-")
	if len(v) != 2 || !core.ValidID(v[0]) || !core.ValidID(v[1]) || unit != mysqlCleanupUnit(v[0], v[1]) {
		return "", "", false
	}
	return v[0], v[1], true
}
func mysqlCleanupInputSHA(c mysqlCleanupController, id string) string {
	b, _ := json.Marshal([]string{c.StageID, c.Binding, c.RecordSHA, c.Program, c.ProgramSHA, id})
	return core.Hash(string(b))
}
func cleanupWorkerFile(id string) string { return "cleanup-worker-" + id + ".json" }

func readMySQLCleanupController(dir string, rec mysqlRehearsalRecord) (*mysqlCleanupController, error) {
	raw, e := rehearsalPrivateBytes(dir, "cleanup-worker.json", 65536)
	if e != nil {
		return nil, e
	}
	var c mysqlCleanupController
	record, e := rehearsalPrivateBytes(dir, "record.json", 32768)
	if e != nil {
		return nil, e
	}
	if decodeNginxGuardObject(raw, &c) != nil || c.Format != 1 || c.StageID != rec.Request.AttemptID || c.Binding != rec.Binding || c.RecordSHA != core.Hash(string(record)) || rec.Phase != "stopped" || !mysqlCleanupProgramPath.MatchString(c.Program) || filepath.Clean(c.Program) != c.Program || len(c.ProgramSHA) != 64 || len(c.Attempts) == 0 || len(c.Attempts) > 32 {
		return nil, errors.New("隔离清理工作进程意图损坏或与原停止记录不符")
	}
	seen := map[string]bool{}
	for _, a := range c.Attempts {
		if !core.ValidID(a.ID) || seen[a.ID] {
			return nil, errors.New("隔离清理尝试身份重复或异常")
		}
		if _, e = time.Parse(time.RFC3339, a.CreatedAt); e != nil {
			return nil, e
		}
		seen[a.ID] = true
	}
	return &c, nil
}
func readMySQLCleanupReceipt(dir string, c mysqlCleanupController, id string) (*mysqlCleanupWorkerReceipt, error) {
	raw, e := rehearsalPrivateBytes(dir, cleanupWorkerFile(id), 16384)
	if e != nil {
		return nil, e
	}
	var r mysqlCleanupWorkerReceipt
	if decodeNginxGuardObject(raw, &r) != nil || r.Format != 1 || r.StageID != c.StageID || r.WorkerID != id || r.InputSHA != mysqlCleanupInputSHA(c, id) {
		return nil, errors.New("隔离清理工作进程回执与原尝试不符")
	}
	switch r.State {
	case "dispatching", "running", "succeeded", "failed":
	default:
		return nil, errors.New("隔离清理工作进程回执阶段异常")
	}
	return &r, nil
}

// RestrictSUIDSGID blocks openat2 entirely on systemd 252. Keep the no-link,
// no-mount-crossing kernel primitive; disable that incompatible filter only for
// this closed helper. Its writable tree is noexec, NNP is set, and its two
// capabilities exclude identity changes, mounting, module loading and FSETID.
// https://freedesktop.org/software/systemd/man/latest/systemd.exec.html#RestrictSUIDSGID=
func mysqlCleanupProperties() []string {
	return []string{"Type=exec", "User=root", "Group=root", "UMask=0077", "Restart=no", "KillMode=control-group", "PrivateTmp=yes", "PrivateNetwork=yes", "PrivateDevices=yes", "ProtectHome=yes", "ProtectSystem=strict", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes", "RestrictSUIDSGID=no", "NoExecPaths=/var/lib /var/lib/private /var/lib/panel-executor/mysql-rehearsals", "LockPersonality=yes", "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_FOWNER", "AmbientCapabilities=", "ReadOnlyPaths=/var/lib/panel-executor", "ReadWritePaths=/var/lib/private /var/lib /var/lib/panel-executor/mysql-rehearsals", "InaccessiblePaths=-/etc/panel -/srv/panel -/var/lib/panel -/var/backups/panel -/var/lib/panel-tasks -/var/lib/panel-waf -/etc/nginx -/etc/ssh -/etc/fail2ban", "MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "CPUQuota=100%", "TasksMax=64", "IOWeight=10", "RuntimeMaxSec=600", "TimeoutStartSec=30", "TimeoutStopSec=15"}
}

func observeMySQLCleanupUnit(ctx context.Context, c mysqlCleanupController, id string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", mysqlCleanupUnit(c.StageID, id), "--property=LoadState,ActiveState,SubState,MainPID,ControlPID,InvocationID,Description,Transient,User,Group,NoNewPrivileges,PrivateNetwork,PrivateDevices,ProtectSystem,ProtectHome,ProtectControlGroups,MemoryMax,MemoryHigh,MemorySwapMax,RuntimeMaxUSec,Restart,KillMode,CapabilityBoundingSet,AmbientCapabilities,RestrictNamespaces,RestrictSUIDSGID,LockPersonality,ExecStart,DropInPaths,Result,ExecMainCode,ExecMainStatus")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	out := &boundedBuffer{max: 32768}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, io.Discard, time.Second
	if e := cmd.Run(); e != nil || out.truncated {
		return nil, errors.New("无法核对原清理工作单元")
	}
	props := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			props[k] = v
		}
	}
	if props["LoadState"] == "not-found" {
		return props, nil
	}
	for k, want := range map[string]string{"Description": "panel mysql cleanup " + mysqlCleanupInputSHA(c, id), "Transient": "yes", "User": "root", "Group": "root", "NoNewPrivileges": "yes", "PrivateNetwork": "yes", "PrivateDevices": "yes", "ProtectSystem": "strict", "ProtectHome": "yes", "ProtectControlGroups": "yes", "MemoryMax": "268435456", "MemoryHigh": "201326592", "MemorySwapMax": "0", "RuntimeMaxUSec": "10min", "Restart": "no", "KillMode": "control-group", "CapabilityBoundingSet": "cap_dac_override cap_fowner", "AmbientCapabilities": "", "RestrictSUIDSGID": "no", "LockPersonality": "yes", "DropInPaths": ""} {
		if props[k] != want {
			return nil, fmt.Errorf("原清理工作单元属性%s变化，拒绝接管", k)
		}
	}
	want := "path=" + c.Program + " ; argv[]=" + c.Program + " --mysql-rehearsal-cleanup-worker " + c.StageID + ":" + id + " ;"
	if strings.Count(props["ExecStart"], "argv[]=") != 1 || !strings.Contains(props["ExecStart"], want) {
		return nil, errors.New("原清理工作单元程序或固定身份变化")
	}
	return props, nil
}

func inspectMySQLCleanupAt(ctx context.Context, base string, id string) (MySQLCleanupStatus, error) {
	out := MySQLCleanupStatus{AttemptID: id, State: "not_dispatched"}
	if !core.ValidID(id) {
		return out, errors.New("清理尝试身份无效")
	}
	dir := filepath.Join(base, id)
	rec, e := readMySQLRehearsalRecord(dir)
	if e != nil {
		return out, e
	}
	if rec.Request.AttemptID != id {
		return out, errors.New("清理尝试目录身份不符")
	}
	cleanup, e := readMySQLRehearsalCleanup(dir, rec)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if cleanup != nil {
		out.CleanupPhase = cleanup.Phase
		if cleanup.Phase == "completed" {
			p, _ := planMySQLRehearsal(rec.Request)
			if e = validateMySQLRehearsalCleanupAbsent(mysqlRehearsalNativeFS(), p, dir, *cleanup); e != nil {
				return out, e
			}
			out.Committed = true
			out.State = "completed"
		}
	}
	c, e := readMySQLCleanupController(dir, rec)
	if errors.Is(e, os.ErrNotExist) {
		return out, nil
	}
	if e != nil {
		return out, e
	}
	worker := c.Attempts[len(c.Attempts)-1].ID
	out.WorkerID, out.Unit = worker, mysqlCleanupUnit(id, worker)
	// Observe the handle before its receipt and the commit image. Reading the
	// cleanup phase first can mix an old "removed" with a new succeeded receipt
	// from one process, incorrectly reporting an interrupted successful cleanup.
	props, e := observeMySQLCleanupUnit(ctx, *c, worker)
	if e != nil {
		return out, e
	}
	r, e := readMySQLCleanupReceipt(dir, *c, worker)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if r != nil {
		out.WorkerState = r.State
	}
	cleanup, e = readMySQLRehearsalCleanup(dir, rec)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if cleanup != nil {
		out.CleanupPhase = cleanup.Phase
		if cleanup.Phase == "completed" {
			p, _ := planMySQLRehearsal(rec.Request)
			if e = validateMySQLRehearsalCleanupAbsent(mysqlRehearsalNativeFS(), p, dir, *cleanup); e != nil {
				return out, e
			}
			out.Committed, out.State = true, "completed"
		}
	}
	if r != nil && r.State == "succeeded" {
		raw, err := rehearsalPrivateBytes(dir, "cleanup.json", 16<<20)
		if err != nil || !out.Committed || r.CleanupSHA != core.Hash(string(raw)) {
			return out, errors.New("原清理成功回执与完整持久清单不符，未声明完成")
		}
	}
	out.ActiveState, out.Result, out.ExitStatus = props["ActiveState"], props["Result"], props["ExecMainStatus"]
	if !out.Committed {
		out.State = "interrupted"
		if props["ActiveState"] == "active" || props["ActiveState"] == "activating" || props["ActiveState"] == "deactivating" {
			out.State = "running"
		} else if props["LoadState"] == "not-found" && (r == nil || r.State == "dispatching") {
			out.State = "dispatch_unconfirmed"
		}
	}
	return out, nil
}

func InspectMySQLRehearsalCleanup(ctx context.Context, id string) (MySQLCleanupStatus, error) {
	if os.Geteuid() != 0 {
		return MySQLCleanupStatus{}, errors.New("清理检查仅允许本机root")
	}
	return inspectMySQLCleanupAt(ctx, mysqlRehearsals, id)
}

func StartMySQLRehearsalCleanup(ctx context.Context, id string, resume bool) (MySQLCleanupStatus, error) {
	var empty MySQLCleanupStatus
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return empty, errors.New("清理启动只允许本机root和原尝试身份")
	}
	dir := filepath.Join(mysqlRehearsals, id)
	rec, e := readMySQLRehearsalRecord(dir)
	if e != nil {
		return empty, e
	}
	if rec.Request.AttemptID != id || rec.Phase != "stopped" {
		return empty, errors.New("先核对并停止原演练")
	}
	program, e := os.Readlink("/proc/self/exe")
	if e != nil || !mysqlCleanupProgramPath.MatchString(program) || filepath.Clean(program) != program {
		return empty, errors.New("清理程序自身路径无效")
	}
	sha, e := verifiedRuntimeFileSHA(program)
	if e != nil {
		return empty, e
	}
	runtimeLock, e := runtimeUseLock()
	if e != nil {
		return empty, e
	}
	defer runtimeLock.Close()
	lock, e := waitMySQLRehearsalAdmission(ctx, mysqlRehearsals)
	if e != nil {
		return empty, e
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	status, e := inspectMySQLCleanupAt(ctx, mysqlRehearsals, id)
	if e != nil {
		return empty, e
	}
	if status.Committed {
		return status, nil
	}
	c, e := readMySQLCleanupController(dir, rec)
	if e == nil {
		if c.Program != program || c.ProgramSHA != sha {
			return status, errors.New("必须使用原已绑定程序核对并接续清理，未替换执行代码")
		}
		if !resume || status.State == "running" {
			return status, nil
		}
		for _, a := range c.Attempts {
			props, e := observeMySQLCleanupUnit(ctx, *c, a.ID)
			if e != nil {
				return status, e
			}
			if props["MainPID"] != "0" || props["ControlPID"] != "0" {
				return status, errors.New("原工作进程仍有句柄，未提交新尝试")
			}
			if empty, e := mysqlRehearsalCgroupEmpty(ctx, mysqlRehearsalPlan{Unit: mysqlCleanupUnit(id, a.ID)}); e != nil || !empty {
				return status, errors.New("原清理工作控制组非空或不可核对")
			}
		}
	} else if errors.Is(e, os.ErrNotExist) {
		if resume {
			return status, errors.New("原清理工作意图不存在，不能伪造接续")
		}
		record, e := rehearsalPrivateBytes(dir, "record.json", 32768)
		if e != nil {
			return status, e
		}
		c = &mysqlCleanupController{Format: 1, StageID: id, Binding: rec.Binding, RecordSHA: core.Hash(string(record)), Program: program, ProgramSHA: sha, Attempts: []mysqlCleanupAttempt{}}
	} else {
		return status, e
	}
	if len(c.Attempts) >= 32 {
		return status, errors.New("原清理工作尝试次数已达上限，保留全部记录")
	}
	worker := core.ID()
	c.Attempts = append(c.Attempts, mysqlCleanupAttempt{ID: worker, CreatedAt: core.Now()})
	if e = writeJSON(filepath.Join(dir, "cleanup-worker.json"), c); e != nil {
		return status, e
	}
	r := mysqlCleanupWorkerReceipt{Format: 1, StageID: id, WorkerID: worker, InputSHA: mysqlCleanupInputSHA(*c, worker), State: "dispatching"}
	if e = writeJSON(filepath.Join(dir, cleanupWorkerFile(worker)), r); e != nil {
		return status, e
	}
	args := []string{"--quiet", "--no-block", "--no-ask-password", "--unit=" + mysqlCleanupUnit(id, worker), "--description=panel mysql cleanup " + r.InputSHA}
	for _, p := range mysqlCleanupProperties() {
		args = append(args, "--property="+p)
	}
	args = append(args, "--setenv=PATH=/usr/bin:/bin", "--setenv=LANG=C", "--setenv=LC_ALL=C", "--setenv=HOME=/nonexistent", "--setenv=GOMEMLIMIT=160MiB", program, "--mysql-rehearsal-cleanup-worker", id+":"+worker)
	// The intent is durable before one submission. A lost reply never triggers
	// another submission; only explicit resume may append a distinct worker ID.
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = io.Discard, io.Discard, time.Second
	_ = cmd.Run()
	lock.Close()
	lock = nil
	return inspectMySQLCleanupAt(ctx, mysqlRehearsals, id)
}

func requireMySQLCleanupWorker(ctx context.Context, c mysqlCleanupController, id string) (map[string]string, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("清理工作进程必须以受限root身份运行")
	}
	props, e := observeMySQLCleanupUnit(ctx, c, id)
	if e != nil {
		return nil, e
	}
	if props["MainPID"] != strconv.Itoa(os.Getpid()) || !core.ValidID(props["InvocationID"]) {
		return nil, errors.New("清理工作进程不属于原独立单元")
	}
	group, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || strings.TrimSpace(string(group)) != "0::/system.slice/"+mysqlCleanupUnit(c.StageID, id) {
		return nil, errors.New("清理工作进程控制组身份异常")
	}
	program, e := os.Readlink("/proc/self/exe")
	if e != nil || program != c.Program {
		return nil, errors.New("原清理程序路径变化")
	}
	sha, e := verifiedRuntimeFileSHA(program)
	if e != nil || sha != c.ProgramSHA {
		return nil, errors.New("原清理程序摘要变化")
	}
	status, e := os.ReadFile("/proc/self/status")
	if e != nil {
		return nil, e
	}
	for _, line := range []string{"CapEff:\t000000000000000a\n", "CapBnd:\t000000000000000a\n", "NoNewPrivs:\t1\n"} {
		if !strings.Contains(string(status), line) {
			return nil, errors.New("清理工作进程能力范围异常")
		}
	}
	for path, readonly := range map[string]bool{"/var/lib/panel-executor": true, mysqlRehearsals: false, "/var/lib/private": false, "/var/lib": false, filepath.Dir(program): true} {
		var st unix.Statfs_t
		if e = unix.Statfs(path, &st); e != nil || (st.Flags&unix.ST_RDONLY != 0) != readonly {
			return nil, errors.New("清理工作进程实际文件系统写入范围异常")
		}
	}
	for _, path := range []string{"/var/lib", "/var/lib/private", mysqlRehearsals} {
		var st unix.Statfs_t
		if e = unix.Statfs(path, &st); e != nil || st.Flags&unix.ST_NOEXEC == 0 {
			return nil, errors.New("清理工作进程可写目录缺少内核禁止执行标志")
		}
	}
	for file, want := range map[string]string{"memory.max": "268435456", "memory.high": "201326592", "memory.swap.max": "0", "pids.max": "64"} {
		raw, e := readModuleProcFile("/sys/fs/cgroup/system.slice/"+mysqlCleanupUnit(c.StageID, id)+"/"+file, 8192)
		if e != nil || strings.TrimSpace(string(raw)) != want {
			return nil, errors.New("清理工作进程实际内核预算变化")
		}
	}
	raw, e := readModuleProcFile("/sys/fs/cgroup/system.slice/"+mysqlCleanupUnit(c.StageID, id)+"/cpu.max", 8192)
	f := strings.Fields(string(raw))
	if e != nil || len(f) != 2 {
		return nil, errors.New("清理工作进程实际CPU预算变化")
	}
	quota, qe := strconv.ParseUint(f[0], 10, 64)
	period, pe := strconv.ParseUint(f[1], 10, 64)
	if qe != nil || pe != nil || quota == 0 || quota != period {
		return nil, errors.New("清理工作进程实际CPU预算变化")
	}
	return props, nil
}

func RunMySQLRehearsalCleanupWorker(ctx context.Context, pair string) error {
	parts := strings.Split(pair, ":")
	if len(parts) != 2 || !core.ValidID(parts[0]) || !core.ValidID(parts[1]) {
		return errors.New("清理工作进程只接受原尝试与原工作身份")
	}
	dir := filepath.Join(mysqlRehearsals, parts[0])
	rec, e := readMySQLRehearsalRecord(dir)
	if e != nil {
		return e
	}
	c, e := readMySQLCleanupController(dir, rec)
	if e != nil {
		return e
	}
	if c.Attempts[len(c.Attempts)-1].ID != parts[1] {
		return errors.New("旧工作进程意图已被明确接续，拒绝执行旧尝试")
	}
	r, e := readMySQLCleanupReceipt(dir, *c, parts[1])
	if e != nil {
		return e
	}
	if r.State != "dispatching" {
		return errors.New("原工作进程已经执行，不能重新运行同一身份")
	}
	props, e := requireMySQLCleanupWorker(ctx, *c, parts[1])
	if e != nil {
		return e
	}
	r.State, r.PID, r.InvocationID, r.StartedAt = "running", os.Getpid(), props["InvocationID"], core.Now()
	r.StartTicks, e = moduleProcessStart("/proc", os.Getpid())
	if e != nil {
		return e
	}
	if e = writeJSON(filepath.Join(dir, cleanupWorkerFile(parts[1])), r); e != nil {
		return e
	}
	cleaned, runErr := cleanupMySQLRehearsalAt(ctx, mysqlRehearsals, rec.Request, nil)
	if runErr == nil && cleaned.Phase != "completed" {
		runErr = errors.New("原清理尚未持久化完成，未保存成功回执")
	}
	r.FinishedAt = core.Now()
	if runErr != nil {
		r.State, r.Error = "failed", runErr.Error()
	} else {
		raw, e := rehearsalPrivateBytes(dir, "cleanup.json", 16<<20)
		if e != nil {
			return e
		}
		r.State, r.CleanupSHA = "succeeded", core.Hash(string(raw))
	}
	if e = writeJSON(filepath.Join(dir, cleanupWorkerFile(parts[1])), r); e != nil {
		return e
	}
	return runErr
}

func activeMySQLCleanupUnits(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", "--state=activating,active,deactivating", "panel-mysql-cleanup-*.service")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	out := &boundedBuffer{max: 65536}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, io.Discard, time.Second
	if e := cmd.Run(); e != nil || out.truncated {
		return nil, errors.New("无法完整核对实际独立清理进程")
	}
	units := map[string]bool{}
	for _, line := range strings.Split(out.String(), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		_, _, ok := parseMySQLCleanupUnit(f[0])
		if len(f) < 4 || !ok || f[1] != "loaded" || f[2] != "active" && f[2] != "activating" && f[2] != "deactivating" || units[f[0]] || len(units) >= 1000 {
			return nil, errors.New("独立清理单元清单异常")
		}
		units[f[0]] = true
	}
	return units, nil
}

func registeredMySQLCleanupWorkers(ctx context.Context, dir string, rec mysqlRehearsalRecord, cleanup *mysqlRehearsalCleanup) ([]string, bool, error) {
	c, e := readMySQLCleanupController(dir, rec)
	if errors.Is(e, os.ErrNotExist) {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, e
	}
	units := []string{}
	pending := cleanup == nil || cleanup.Phase != "completed"
	for _, a := range c.Attempts {
		units = append(units, mysqlCleanupUnit(c.StageID, a.ID))
		if _, e := readMySQLCleanupReceipt(dir, *c, a.ID); e != nil && !errors.Is(e, os.ErrNotExist) {
			return nil, false, e
		}
		if !pending {
			empty, e := mysqlRehearsalCgroupEmpty(ctx, mysqlRehearsalPlan{Unit: mysqlCleanupUnit(c.StageID, a.ID)})
			if e != nil {
				return nil, false, e
			}
			if !empty {
				pending = true
			}
		}
	}
	return units, pending, nil
}
