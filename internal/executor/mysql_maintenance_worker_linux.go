//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func mysqlMaintenanceWorkerProperties(base string) []string {
	return []string{"Type=exec", "User=root", "Group=root", "UMask=0077", "Restart=no", "KillMode=control-group", "PrivateTmp=yes", "PrivateNetwork=yes", "PrivateDevices=yes", "ProtectHome=yes", "ProtectSystem=strict", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes", "RestrictSUIDSGID=no", "LockPersonality=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "ReadOnlyPaths=/etc/panel/mysql /opt/panel /var/lib/panel-executor /var/backups/panel/mysql", "ReadWritePaths=" + base + " /var/lib/panel-executor/mysql-backup-use.lock", "NoExecPaths=" + base, "InaccessiblePaths=-/var/lib/panel -/var/lib/panel-tasks -/var/lib/panel-waf -/etc/nginx -/etc/ssh -/etc/fail2ban -/srv/panel", "MemoryHigh=128M", "MemoryMax=192M", "MemorySwapMax=0", "CPUQuota=100%", "TasksMax=64", "IOWeight=10", "RuntimeMaxSec=600", "TimeoutStartSec=30", "TimeoutStopSec=15"}
}

func observeMySQLMaintenanceWorker(ctx context.Context, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) (map[string]string, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(wait, "/usr/bin/systemctl", "show", mysqlMaintenanceWorkerUnit(c.JobID, a.ID), "--property=LoadState,ActiveState,MainPID,ControlPID,Job,InvocationID,Description,Transient,User,Group,NoNewPrivileges,PrivateNetwork,PrivateDevices,ProtectSystem,ProtectHome,ProtectControlGroups,MemoryMax,MemoryHigh,MemorySwapMax,TasksMax,CPUQuotaPerSecUSec,RuntimeMaxUSec,Restart,KillMode,CapabilityBoundingSet,AmbientCapabilities,ExecStart,DropInPaths,Result,ExecMainStatus,ControlGroup")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out := &boundedBuffer{max: 32 << 10}
	cmd.Stdout, cmd.Stderr = out, io.Discard
	if e := cmd.Run(); e != nil || out.truncated {
		return nil, errors.New("无法核对原独立管理员清理单元")
	}
	p := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("原工作单元观察不完整")
		}
		if _, seen := p[k]; seen {
			return nil, errors.New("原工作单元观察重复")
		}
		p[k] = v
	}
	for _, key := range []string{"LoadState", "ActiveState", "MainPID", "ControlPID", "Job", "ControlGroup"} {
		if _, ok := p[key]; !ok {
			return nil, errors.New("原工作进程缺少明确句柄")
		}
	}
	if p["LoadState"] == "not-found" {
		if p["ActiveState"] != "inactive" || p["MainPID"] != "0" || p["ControlPID"] != "0" || p["ControlGroup"] != "" || p["Job"] != "" && p["Job"] != "0" {
			return nil, errors.New("原工作单元缺失但句柄矛盾")
		}
		return p, nil
	}
	for k, want := range map[string]string{"LoadState": "loaded", "Description": "panel mysql maintenance " + mysqlMaintenanceWorkInput(c, a), "Transient": "yes", "User": "root", "Group": "root", "NoNewPrivileges": "yes", "PrivateNetwork": "yes", "PrivateDevices": "yes", "ProtectSystem": "strict", "ProtectHome": "yes", "ProtectControlGroups": "yes", "MemoryHigh": "134217728", "MemoryMax": "201326592", "MemorySwapMax": "0", "TasksMax": "64", "CPUQuotaPerSecUSec": "1s", "RuntimeMaxUSec": "10min", "Restart": "no", "KillMode": "control-group", "CapabilityBoundingSet": "", "AmbientCapabilities": "", "DropInPaths": ""} {
		if p[k] != want {
			return nil, fmt.Errorf("原独立清理单元属性%s变化，未接管", k)
		}
	}
	want := "path=" + c.Program + " ; argv[]=" + c.Program + " --mysql-maintenance-cleanup-worker " + c.JobID + ":" + a.ID + " ;"
	if strings.Count(p["ExecStart"], "argv[]=") != 1 || !strings.Contains(p["ExecStart"], want) {
		return nil, errors.New("原独立清理程序或固定参数变化")
	}
	if p["ControlGroup"] != "" && p["ControlGroup"] != "/system.slice/"+mysqlMaintenanceWorkerUnit(c.JobID, a.ID) {
		return nil, errors.New("原工作控制组路径变化")
	}
	return p, nil
}

func mysqlMaintenanceWorkersStopped(ctx context.Context, c mysqlMaintenanceWorkController) error {
	for _, a := range c.Attempts {
		p, e := observeMySQLMaintenanceWorker(ctx, c, a)
		if e != nil {
			return e
		}
		if p["MainPID"] != "0" || p["ControlPID"] != "0" || p["ActiveState"] != "inactive" && p["ActiveState"] != "failed" || p["Job"] != "" && p["Job"] != "0" && !strings.HasPrefix(p["Job"], "0 ") {
			return errors.New("原独立工作进程仍存在，未创建新尝试")
		}
		empty, e := mysqlRehearsalCgroupEmpty(ctx, mysqlRehearsalPlan{Unit: mysqlMaintenanceWorkerUnit(c.JobID, a.ID)})
		if e != nil || !empty {
			return errors.New("原独立工作控制组未确认空，未接续")
		}
	}
	return nil
}

func verifyMySQLMaintenanceWorkSuccessAt(base string, r mysqlMaintenanceAdminRecord, w mysqlMaintenanceWorkReceipt) error {
	if r.Phase != "retired" || r.Secret != "" {
		return errors.New("原工作成功但管理员未退役")
	}
	raw, e := rehearsalPrivateBytes(base, r.Operation.JobID+".administrator.json", maxMySQLRestoreMaintenance)
	if e != nil || core.Hash(string(raw)) != w.RetiredSHA {
		return errors.New("原成功回执的退役记录变化")
	}
	_, e = readMySQLMaintenanceCleanupAt(base, r)
	if w.CleanupMissing {
		if !errors.Is(e, os.ErrNotExist) || !r.Retirement.WasAbsent {
			return errors.New("原清理缺失证明不匹配")
		}
		return nil
	}
	if e != nil {
		return e
	}
	raw, e = rehearsalPrivateBytes(base, r.Operation.JobID+".administrator-cleanup.json", 128<<10)
	if e != nil || core.Hash(string(raw)) != w.CleanupSHA {
		return errors.New("原成功回执的清理历史变化")
	}
	return nil
}

func inspectMySQLMaintenanceWorkerAt(ctx context.Context, base, id string) (MySQLMaintenanceCleanupStatus, error) {
	var empty MySQLMaintenanceCleanupStatus
	for pass := 0; pass < 2; pass++ {
		r, e := readMySQLMaintenanceAdminAt(base, id)
		if e != nil {
			return empty, e
		}
		c, e := readMySQLMaintenanceWorkAt(base, r)
		if errors.Is(e, os.ErrNotExist) {
			s, e := inspectMySQLMaintenanceCleanupAt(base, id)
			s.State = "not_dispatched"
			if s.Retired {
				s.State = "completed"
			}
			return s, e
		}
		if e != nil {
			return empty, e
		}
		a := c.Attempts[len(c.Attempts)-1]
		p, e := observeMySQLMaintenanceWorker(ctx, c, a)
		if e != nil {
			return empty, e
		}
		w, e := readMySQLMaintenanceWorkReceiptAt(base, c, a)
		missing := errors.Is(e, os.ErrNotExist)
		if e != nil && !missing {
			return empty, e
		}
		r, e = readMySQLMaintenanceAdminAt(base, id)
		if e != nil {
			return empty, e
		}
		latest, e := readMySQLMaintenanceWorkAt(base, r)
		if e != nil {
			return empty, e
		}
		if latest.Attempts[len(latest.Attempts)-1].ID != a.ID {
			continue
		}
		s, e := inspectMySQLMaintenanceCleanupAt(base, id)
		if e != nil {
			return empty, e
		}
		s.WorkerID, s.Unit, s.WorkerState, s.ActiveState, s.PlannedCleanupID = a.ID, mysqlMaintenanceWorkerUnit(id, a.ID), w.State, p["ActiveState"], a.CleanupID
		if w.State == "succeeded" {
			if e = verifyMySQLMaintenanceWorkSuccessAt(base, r, w); e != nil {
				return empty, e
			}
		}
		s.State = "interrupted"
		if p["ActiveState"] == "active" || p["ActiveState"] == "activating" || p["ActiveState"] == "deactivating" {
			s.State = "running"
		} else if w.State == "succeeded" {
			if e = mysqlMaintenanceWorkersStopped(ctx, c); e != nil {
				return empty, e
			}
			s.State = "completed"
		} else if p["LoadState"] == "not-found" && (missing || w.State == "dispatching") {
			s.State = "dispatch_unconfirmed"
		}
		return s, nil
	}
	return empty, errors.New("原工作意图正在变更，请读取原任务")
}

func startMySQLMaintenanceWorkerAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, id string, resume bool, program string, submit func(context.Context, mysqlMaintenanceWorkController, mysqlMaintenanceWorkAttempt) error) (MySQLMaintenanceCleanupStatus, error) {
	var empty MySQLMaintenanceCleanupStatus
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, id)
	if e != nil {
		return empty, e
	}
	lock, e := mysqlMaintenanceWorkLockAt(fs.Guards, id)
	if e != nil {
		status, inspect := inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, id)
		if inspect == nil && status.State == "running" {
			return status, nil
		}
		return empty, e
	}
	defer lock.Close()
	r, e = readMySQLMaintenanceAdminAt(fs.Guards, id)
	if e != nil {
		return empty, e
	}
	c, e := readMySQLMaintenanceWorkAt(fs.Guards, r)
	if e == nil {
		status, inspect := inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, id)
		if inspect != nil {
			return empty, inspect
		}
		if !resume || status.State == "completed" || status.State == "running" {
			return status, nil
		}
		if e = mysqlMaintenanceWorkersStopped(ctx, c); e != nil {
			return empty, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	} else {
		if r.Phase == "retired" {
			return inspectMySQLMaintenanceWorkerAt(ctx, fs.Guards, id)
		}
		if resume {
			return empty, errors.New("原工作意图不存在，请明确启动而不是伪造接续")
		}
	}
	if r.Format != 2 || r.Retirement == nil || r.Phase != "dropping" && r.Phase != "retired" {
		return empty, errors.New("原管理员尚无格式2退役决定")
	}
	sha, e := verifiedRuntimeFileSHA(program)
	if e != nil {
		return empty, e
	}
	if c.Format != 0 && (c.Program != program || c.ProgramSHA != sha) {
		return empty, errors.New("必须使用原已绑定程序接续，未替换执行代码")
	}
	if c.Format == 0 {
		c = mysqlMaintenanceWorkController{Format: 1, JobID: id, AdminBinding: r.Binding, RetirementSHA: mysqlMaintenanceWorkRetirementSHA(r), Program: program, ProgramSHA: sha, Attempts: []mysqlMaintenanceWorkAttempt{}}
	}
	if len(c.Attempts) >= 16 {
		return empty, errors.New("原工作尝试已到16次上限，保留原历史")
	}
	unlock, e := lockMySQLMaintenanceAuthorityAt(fs, r.Operation.Server.ID)
	if e != nil {
		return empty, e
	}
	defer unlock()
	a := mysqlMaintenanceWorkAttempt{ID: core.ID(), CreatedAt: core.Now(), RetiredOnly: r.Phase == "retired"}
	if !a.RetiredOnly {
		authority, e := readMySQLMaintenanceAuthorityAt(fs, r.Operation)
		if e != nil {
			return empty, e
		}
		if authority.Decision != r.Retirement.Decision {
			return empty, errors.New("原管理员决定不对应已结案原任务")
		}
		if _, e = mysqlMaintenanceAdminRetirementBindingAt(fs.Guards, r, authority.Decision); e != nil {
			return empty, e
		}
		if e = fenceMySQLMaintenanceDispatch(ctx, id); e != nil {
			return empty, e
		}
		files, e := holdMySQLMaintenanceArchives(ctx, fs.Backups, authority)
		if e != nil {
			return empty, e
		}
		for _, f := range files {
			f.Close()
		}
		a.Authority = authority.Binding
	}
	if e = captureMySQLMaintenanceWorkBase(fs.Guards, r, &a); e != nil {
		return empty, e
	}
	c.Attempts = append(c.Attempts, a)
	if e = saveMySQLMaintenanceWorkAt(fs.Guards, r, c); e != nil {
		return empty, e
	}
	w := mysqlMaintenanceWorkReceipt{Format: 1, JobID: id, WorkerID: a.ID, InputSHA: mysqlMaintenanceWorkInput(c, a), State: "dispatching"}
	if e = saveMySQLMaintenanceWorkReceiptAt(fs.Guards, c, a, w); e != nil {
		return empty, e
	}
	// Exactly one submission after both durable intents. Ignore an ambiguous
	// response and inspect this original handle; never issue a second Start call.
	_ = submit(ctx, c, a)
	// Worker waits on this controller lock, and on the same instance lock. Let
	// the caller return the durable handle even before it can claim its receipt.
	return MySQLMaintenanceCleanupStatus{JobID: id, AdministratorState: r.Phase, Retired: r.Phase == "retired", WorkerID: a.ID, Unit: mysqlMaintenanceWorkerUnit(id, a.ID), WorkerState: "dispatching", PlannedCleanupID: a.CleanupID, State: "dispatch_unconfirmed"}, nil
}

func submitMySQLMaintenanceWorker(ctx context.Context, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) error {
	args := []string{"--quiet", "--no-block", "--no-ask-password", "--unit=" + mysqlMaintenanceWorkerUnit(c.JobID, a.ID), "--description=panel mysql maintenance " + mysqlMaintenanceWorkInput(c, a)}
	for _, p := range mysqlMaintenanceWorkerProperties(mysqlRestoreMaintenanceGuards) {
		args = append(args, "--property="+p)
	}
	args = append(args, "--setenv=PATH=/usr/bin:/bin", "--setenv=LANG=C", "--setenv=LC_ALL=C", "--setenv=HOME=/nonexistent", "--setenv=GOMEMLIMIT=128MiB", c.Program, "--mysql-maintenance-cleanup-worker", c.JobID+":"+a.ID)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = io.Discard, io.Discard, time.Second
	return cmd.Run()
}

func StartMySQLMaintenanceCleanup(ctx context.Context, id string, resume bool) (MySQLMaintenanceCleanupStatus, error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return MySQLMaintenanceCleanupStatus{}, errors.New("独立管理员清理仅允许本机root和原任务ID")
	}
	program, e := os.Readlink("/proc/self/exe")
	if e != nil {
		return MySQLMaintenanceCleanupStatus{}, e
	}
	return startMySQLMaintenanceWorkerAt(ctx, managedMySQLMaintenanceFS(), id, resume, program, submitMySQLMaintenanceWorker)
}

func requireMySQLMaintenanceWorker(ctx context.Context, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) (map[string]string, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("独立管理员清理仅允许运行在受限root单元")
	}
	p, e := observeMySQLMaintenanceWorker(ctx, c, a)
	if e != nil {
		return nil, e
	}
	if p["MainPID"] != strconv.Itoa(os.Getpid()) || !core.ValidID(p["InvocationID"]) || os.Getenv("INVOCATION_ID") != p["InvocationID"] {
		return nil, errors.New("工作进程不属于原单元与Invocation")
	}
	unit := mysqlMaintenanceWorkerUnit(c.JobID, a.ID)
	raw, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || strings.TrimSpace(string(raw)) != "0::/system.slice/"+unit {
		return nil, errors.New("工作进程不在原控制组")
	}
	program, e := os.Readlink("/proc/self/exe")
	if e != nil || program != c.Program {
		return nil, errors.New("原工作程序路径变化")
	}
	sha, e := verifiedRuntimeFileSHA(program)
	if e != nil || sha != c.ProgramSHA {
		return nil, errors.New("原工作程序摘要变化")
	}
	raw, e = os.ReadFile("/proc/self/status")
	if e != nil {
		return nil, e
	}
	for _, line := range []string{"CapEff:\t0000000000000000\n", "CapBnd:\t0000000000000000\n", "NoNewPrivs:\t1\n"} {
		if !strings.Contains(string(raw), line) {
			return nil, errors.New("实际工作进程权限范围变化")
		}
	}
	for path, ro := range map[string]bool{mysqlRestoreMaintenanceGuards: false, "/var/lib/panel-executor": true, "/etc/panel/mysql": true, "/opt/panel": true, "/var/backups/panel/mysql": true, filepath.Dir(program): true} {
		var st unix.Statfs_t
		if e = unix.Statfs(path, &st); e != nil || (st.Flags&unix.ST_RDONLY != 0) != ro {
			return nil, errors.New("实际工作文件系统范围变化")
		}
	}
	group := "/sys/fs/cgroup/system.slice/" + unit + "/"
	for file, want := range map[string]string{"memory.high": "134217728", "memory.max": "201326592", "memory.swap.max": "0", "pids.max": "64"} {
		raw, e = readModuleProcFile(group+file, 8192)
		if e != nil || strings.TrimSpace(string(raw)) != want {
			return nil, errors.New("实际工作内核预算变化")
		}
	}
	raw, e = readModuleProcFile(group+"cpu.max", 8192)
	f := strings.Fields(string(raw))
	if e != nil || len(f) != 2 || f[0] != f[1] || f[0] == "0" || f[0] == "max" {
		return nil, errors.New("实际工作CPU预算变化")
	}
	return p, nil
}

func RunMySQLMaintenanceCleanupWorker(ctx context.Context, pair string) error {
	parts := strings.Split(pair, ":")
	if len(parts) != 2 || !core.ValidID(parts[0]) || !core.ValidID(parts[1]) {
		return errors.New("独立清理工作进程只接受原job与worker")
	}
	fs := managedMySQLMaintenanceFS()
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, parts[0])
	if e != nil {
		return e
	}
	// The one submitter still holds this lock until its one Start call returns.
	// Wait only for that handoff; never resubmit or bypass the identity checks.
	var lock *os.File
	deadline := time.Now().Add(5 * time.Second)
	for {
		lock, e = mysqlMaintenanceWorkLockAt(fs.Guards, parts[0])
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer lock.Close()
	c, e := readMySQLMaintenanceWorkAt(fs.Guards, r)
	if e != nil {
		return e
	}
	a := c.Attempts[len(c.Attempts)-1]
	if a.ID != parts[1] {
		return errors.New("迟到工作进程已被明确接续")
	}
	w, e := readMySQLMaintenanceWorkReceiptAt(fs.Guards, c, a)
	if e != nil {
		return e
	}
	if w.State != "dispatching" {
		return errors.New("原工作身份不能再次执行")
	}
	p, e := requireMySQLMaintenanceWorker(ctx, c, a)
	if e != nil {
		return e
	}
	if e = verifyMySQLMaintenanceWorkLeaseAt(ctx, fs.Guards, r, c, a); e != nil {
		return e
	}
	w.State, w.PID, w.Invocation, w.StartedAt = "running", os.Getpid(), p["InvocationID"], core.Now()
	w.StartTicks, e = moduleProcessStart("/proc", os.Getpid())
	if e != nil {
		return e
	}
	if e = saveMySQLMaintenanceWorkReceiptAt(fs.Guards, c, a, w); e != nil {
		return e
	}
	lease := func(cctx context.Context) error {
		current, e := readMySQLMaintenanceAdminAt(fs.Guards, c.JobID)
		if e != nil {
			return e
		}
		if e = verifyMySQLMaintenanceWorkLeaseAt(cctx, fs.Guards, current, c, a); e != nil {
			return e
		}
		if !a.RetiredOnly {
			authority, e := readMySQLMaintenanceAuthorityAt(fs, r.Operation)
			if e != nil {
				return e
			}
			if authority.Binding != a.Authority {
				return errors.New("原工作依据的数据决定变化")
			}
		}
		return nil
	}
	_, runErr := runManagedMySQLMaintenanceCleanupAt(ctx, fs, c.JobID, a.CleanupID, lease)
	w.FinishedAt = core.Now()
	if runErr != nil {
		w.State, w.Error = "failed", runErr.Error()
		if len(w.Error) > 4096 {
			w.Error = "原错误超过界限，SHA256=" + core.Hash(w.Error)
		}
	} else {
		current, e := readMySQLMaintenanceAdminAt(fs.Guards, c.JobID)
		if e != nil {
			return e
		}
		if current.Phase != "retired" || current.Secret != "" {
			return errors.New("原管理员未退役，不保存成功回执")
		}
		raw, e := rehearsalPrivateBytes(fs.Guards, c.JobID+".administrator.json", maxMySQLRestoreMaintenance)
		if e != nil {
			return e
		}
		w.State, w.RetiredSHA = "succeeded", core.Hash(string(raw))
		_, e = readMySQLMaintenanceCleanupAt(fs.Guards, current)
		if errors.Is(e, os.ErrNotExist) && current.Retirement.WasAbsent {
			w.CleanupMissing = true
		} else if e != nil {
			return e
		} else {
			raw, e = rehearsalPrivateBytes(fs.Guards, c.JobID+".administrator-cleanup.json", 128<<10)
			if e != nil {
				return e
			}
			w.CleanupSHA = core.Hash(string(raw))
		}
	}
	if e = saveMySQLMaintenanceWorkReceiptAt(fs.Guards, c, a, w); e != nil {
		return e
	}
	return runErr
}
