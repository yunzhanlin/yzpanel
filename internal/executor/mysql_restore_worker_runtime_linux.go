//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func mysqlWholeRecoveryWorkerUnit(job, worker string) string {
	return "panel-mysql-restore-recovery-" + job + "-" + worker + ".service"
}

func parseMySQLWholeRecoveryWorkerUnit(unit string) (string, string, bool) {
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(unit, "panel-mysql-restore-recovery-"), ".service"), "-")
	if len(parts) != 2 || !core.ValidID(parts[0]) || !core.ValidID(parts[1]) || unit != mysqlWholeRecoveryWorkerUnit(parts[0], parts[1]) {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// Recovery must authenticate the ORIGINAL managed 127.0.0.1 application user.
// An isolated network namespace or an AF_UNIX-only sandbox would silently make
// that required final check impossible. Keep host loopback, deny all other IPs.
// CHOWN/FOWNER/SETUID/SETGID are used by importClient's sealed, unprivileged
// credential client; DAC_OVERRIDE/SYS_PTRACE attest the original DynamicUser
// rehearsal before stopping it. No directory deletion or SYS_ADMIN is allowed.
const mysqlWholeRecoveryCapabilities = "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETGID CAP_SETUID CAP_SYS_PTRACE"
const mysqlWholeRecoveryProcCapabilities = "00000000000800cb"

func mysqlWholeRecoveryWritablePaths(server string) []string {
	return []string{mysqlJobs, mysqlOverwrites, mysqlRestoreMaintenanceGuards, mysqlRestoreRehearsalPlans, mysqlRestoreEnvironments, mysqlRehearsals, mysqlWholeRecoveryWorkers, "/var/lib/panel-executor/mysql-backup-use.lock", filepath.Join(mysqlRoot, server, "databases")}
}

func mysqlWholeRecoveryNoExecPaths(server string) []string {
	// systemd252 can keep only RDONLY when the same parent also appears in
	// ReadOnlyPaths. Require NOEXEC on the actual writable child mounts instead.
	paths := []string{}
	for _, path := range mysqlWholeRecoveryWritablePaths(server) {
		if path != "/var/lib/panel-executor/mysql-backup-use.lock" {
			paths = append(paths, path)
		}
	}
	return paths
}

func mysqlWholeRecoveryWorkerProperties(server string) ([]string, error) {
	if !core.ValidID(server) {
		return nil, errors.New("原恢复工作没有固定实例ID")
	}
	return []string{
		"Type=exec", "User=root", "Group=root", "UMask=0077", "Restart=no", "KillMode=control-group",
		"PrivateTmp=yes", "PrivateNetwork=no", "PrivateDevices=yes", "ProtectHome=yes", "ProtectSystem=strict",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "NoNewPrivileges=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET", "IPAddressDeny=any", "IPAddressAllow=127.0.0.1/32",
		"RestrictNamespaces=yes", "RestrictSUIDSGID=no", "LockPersonality=yes",
		"CapabilityBoundingSet=" + mysqlWholeRecoveryCapabilities, "AmbientCapabilities=",
		"ReadOnlyPaths=/etc/panel/mysql /opt/panel /var/lib/panel-executor /var/backups/panel/mysql",
		"ReadWritePaths=" + strings.Join(mysqlWholeRecoveryWritablePaths(server), " "),
		// Explicit nested NOEXEC survives writable bind mounts of each child.
		"NoExecPaths=" + strings.Join(mysqlWholeRecoveryNoExecPaths(server), " "),
		"InaccessiblePaths=-/var/lib/panel -/var/lib/panel-tasks -/var/lib/panel-waf -/etc/nginx -/etc/ssh -/etc/fail2ban -/srv/panel",
		"MemoryHigh=192M", "MemoryMax=256M", "MemorySwapMax=0", "CPUQuota=100%", "TasksMax=64", "IOWeight=10",
		"RuntimeMaxSec=1200", "TimeoutStartSec=30", "TimeoutStopSec=15",
	}, nil
}

// Unit properties alone do not establish quiescence. The caller additionally
// verifies the complete, fixed cgroup (including descendants) for stopped units.
func mysqlWholeRecoveryViewFromProperties(p map[string]string, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, server string, emptyGroup func() (bool, error)) (mysqlWholeRecoveryWorkerView, error) {
	var none mysqlWholeRecoveryWorkerView
	if emptyGroup == nil || !core.ValidID(server) || !core.ValidID(c.JobID) || !core.ValidID(a.ID) || !validMySQLPrivilegeSHA(mysqlWholeRecoveryWorkInput(c, a)) {
		return none, errors.New("原恢复工作缺少固定单元或控制组观察器")
	}
	for _, k := range []string{"LoadState", "ActiveState", "MainPID", "ControlPID", "Job", "ControlGroup"} {
		if _, ok := p[k]; !ok {
			return none, errors.New("原恢复单元缺少明确句柄")
		}
	}
	main, e1 := strconv.Atoi(p["MainPID"])
	control, e2 := strconv.Atoi(p["ControlPID"])
	if e1 != nil || e2 != nil || main < 0 || control < 0 || strconv.Itoa(main) != p["MainPID"] || strconv.Itoa(control) != p["ControlPID"] {
		return none, errors.New("原恢复单元进程句柄无效")
	}
	jobEmpty := p["Job"] == "" || p["Job"] == "0" || p["Job"] == "0 /"
	if p["LoadState"] == "not-found" {
		if p["ActiveState"] != "inactive" || main != 0 || control != 0 || p["ControlGroup"] != "" || !jobEmpty {
			return none, errors.New("原恢复单元缺失但仍有活动句柄")
		}
		empty, e := emptyGroup()
		if e != nil || !empty {
			return none, errors.New("缺失单元的原控制组未确认空")
		}
		return mysqlWholeRecoveryWorkerView{Missing: true, Stopped: true}, nil
	}
	expected := map[string]string{
		"LoadState": "loaded", "Description": "panel mysql restore recovery " + mysqlWholeRecoveryWorkInput(c, a),
		"Transient": "yes", "Type": "exec", "User": "root", "Group": "root", "UMask": "0077",
		"NoNewPrivileges": "yes", "PrivateNetwork": "no", "PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectSystem": "strict",
		"ProtectHome": "yes", "ProtectControlGroups": "yes", "ProtectKernelModules": "yes", "ProtectKernelTunables": "yes",
		"RestrictSUIDSGID": "no", "LockPersonality": "yes", "RestrictNamespaces": "yes",
		"MemoryHigh": "201326592", "MemoryMax": "268435456", "MemorySwapMax": "0", "TasksMax": "64", "CPUQuotaPerSecUSec": "1s",
		"IOWeight": "10", "RuntimeMaxUSec": "20min", "TimeoutStartUSec": "30s", "TimeoutStopUSec": "15s",
		"Restart": "no", "KillMode": "control-group", "CapabilityBoundingSet": "cap_chown cap_dac_override cap_fowner cap_setgid cap_setuid cap_sys_ptrace",
		"AmbientCapabilities": "", "DropInPaths": mysqlWholeRecoveryNamespacePolicyPath,
		"ReadOnlyPaths":           "/etc/panel/mysql /opt/panel /var/lib/panel-executor /var/backups/panel/mysql",
		"ReadWritePaths":          strings.Join(mysqlWholeRecoveryWritablePaths(server), " "),
		"NoExecPaths":             strings.Join(mysqlWholeRecoveryNoExecPaths(server), " "),
		"InaccessiblePaths":       "-/var/lib/panel -/var/lib/panel-tasks -/var/lib/panel-waf -/etc/nginx -/etc/ssh -/etc/fail2ban -/srv/panel",
		"RestrictAddressFamilies": "AF_UNIX AF_INET", "IPAddressAllow": "127.0.0.1/32", "IPAddressDeny": "0.0.0.0/0 ::/0",
	}
	for k, want := range expected {
		got, ok := p[k]
		matches := got == want
		switch k {
		case "ReadOnlyPaths", "ReadWritePaths", "NoExecPaths", "InaccessiblePaths", "RestrictAddressFamilies", "IPAddressAllow", "IPAddressDeny":
			matches = mysqlWholeRecoverySameSet(got, want)
		}
		if !ok || !matches {
			return none, fmt.Errorf("原恢复单元属性%s变化或缺失，未接管", k)
		}
	}
	want := "path=" + c.Program + " ; argv[]=" + c.Program + " --mysql-restore-recovery-worker " + c.JobID + ":" + a.ID + " ;"
	if strings.Count(p["ExecStart"], "argv[]=") != 1 || !strings.HasPrefix(p["ExecStart"], "{ "+want) || !strings.HasSuffix(p["ExecStart"], " }") {
		return none, errors.New("原恢复单元程序或固定参数变化")
	}
	unit := mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID)
	if p["ControlGroup"] != "" && p["ControlGroup"] != "/system.slice/"+unit {
		return none, errors.New("原恢复单元控制组路径变化")
	}
	switch p["ActiveState"] {
	case "active", "activating", "deactivating", "reloading":
		return mysqlWholeRecoveryWorkerView{Active: true}, nil
	case "inactive", "failed":
		if main != 0 || control != 0 || !jobEmpty {
			return mysqlWholeRecoveryWorkerView{Active: true}, nil
		}
		empty, e := emptyGroup()
		if e != nil {
			return none, e
		}
		if !empty {
			return mysqlWholeRecoveryWorkerView{Active: true}, nil
		}
		return mysqlWholeRecoveryWorkerView{Stopped: true}, nil
	default:
		return none, errors.New("原恢复单元状态未知，未认定已停止")
	}
}

// systemd canonicalizes some lists (notably AF_INET before AF_UNIX). Compare
// exact membership with no duplicates; never accept an added writable scope.
func mysqlWholeRecoverySameSet(got, want string) bool {
	a, b := strings.Fields(got), strings.Fields(want)
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range a {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			return false
		}
		delete(seen, v)
	}
	return len(seen) == 0
}

func mysqlWholeRecoverySystemdProperties(ctx context.Context, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) (map[string]string, error) {
	keys := "LoadState,ActiveState,MainPID,ControlPID,Job,InvocationID,Description,Transient,Type,User,Group,UMask,NoNewPrivileges,PrivateNetwork,PrivateTmp,PrivateDevices,ProtectSystem,ProtectHome,ProtectControlGroups,ProtectKernelModules,ProtectKernelTunables,RestrictSUIDSGID,LockPersonality,RestrictNamespaces,MemoryMax,MemoryHigh,MemorySwapMax,TasksMax,CPUQuotaPerSecUSec,IOWeight,RuntimeMaxUSec,TimeoutStartUSec,TimeoutStopUSec,Restart,KillMode,CapabilityBoundingSet,AmbientCapabilities,ExecStart,DropInPaths,ControlGroup,ReadOnlyPaths,ReadWritePaths,NoExecPaths,InaccessiblePaths,RestrictAddressFamilies,IPAddressAllow,IPAddressDeny"
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(wait, "/usr/bin/systemctl", "show", mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID), "--property="+keys)
	cmd.Env, cmd.Stderr, cmd.WaitDelay = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}, io.Discard, time.Second
	out := &boundedBuffer{max: 32 << 10}
	cmd.Stdout = out
	if e := cmd.Run(); e != nil || out.truncated {
		return nil, errors.New("原恢复单元观察不完整，请继续查询同一工作句柄")
	}
	p := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("原恢复单元属性格式不完整")
		}
		if _, seen := p[k]; seen {
			return nil, errors.New("原恢复单元属性重复")
		}
		p[k] = v
	}
	return p, nil
}

func observeMySQLWholeRecoveryWorker(ctx context.Context, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error) {
	if e := verifyMySQLWholeRecoveryNamespacePolicyAt("/"); e != nil {
		return mysqlWholeRecoveryWorkerView{}, e
	}
	j, e := readMySQLJob(c.JobID)
	if e != nil || !validMySQLWholeRecoveryController(c, j) {
		return mysqlWholeRecoveryWorkerView{}, errors.New("原恢复单元与原任务绑定不符")
	}
	p, e := mysqlWholeRecoverySystemdProperties(ctx, c, a)
	if e != nil {
		return mysqlWholeRecoveryWorkerView{}, e
	}
	if pid, e := strconv.Atoi(p["MainPID"]); e == nil && pid > 0 {
		if e := verifyMySQLWholeRecoveryObservedProcess(ctx, p, c, a, pid); e != nil {
			return mysqlWholeRecoveryWorkerView{}, e
		}
	}
	return mysqlWholeRecoveryViewFromProperties(p, c, a, j.Operation.Server.ID, func() (bool, error) {
		return mysqlRehearsalCgroupEmpty(ctx, mysqlRehearsalPlan{Unit: mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID)})
	})
}

func verifyMySQLWholeRecoveryObservedProcess(ctx context.Context, p map[string]string, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, pid int) error {
	if !core.ValidID(p["InvocationID"]) || p["ControlGroup"] != "/system.slice/"+mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID) {
		return errors.New("原恢复活动进程没有相同的控制组与Invocation")
	}
	start, e := moduleProcessStart("/proc", pid)
	if e != nil {
		return errors.New("原恢复活动进程正在变化，请重读同一任务")
	}
	program, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil || program != c.Program {
		return errors.New("原恢复活动进程程序变化")
	}
	raw, e := readModuleProcFile(fmt.Sprintf("/proc/%d/cmdline", pid), 8192)
	if e != nil || string(raw) != c.Program+"\x00--mysql-restore-recovery-worker\x00"+c.JobID+":"+a.ID+"\x00" {
		return errors.New("原恢复活动进程参数变化")
	}
	raw, e = readModuleProcFile(fmt.Sprintf("/proc/%d/cgroup", pid), 8192)
	if e != nil || strings.TrimSpace(string(raw)) != "0::/system.slice/"+mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID) {
		return errors.New("原恢复活动进程实际控制组变化")
	}
	sha, e := verifiedRuntimeFileSHA(c.Program)
	if e != nil || sha != c.ProgramSHA {
		return errors.New("原恢复活动程序摘要变化")
	}
	w, e := readMySQLWholeRecoveryWorkReceiptAt(mysqlWholeRecoveryWorkers, c, a)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e == nil && w.State != "dispatching" && (w.PID != pid || w.StartTicks != start || w.Invocation != p["InvocationID"]) {
		return errors.New("原恢复活动进程与原工作回执身份不同")
	}
	after, e := moduleProcessStart("/proc", pid)
	if e != nil || after != start || ctx.Err() != nil {
		return errors.New("原恢复活动进程观察中变化，请重读同一任务")
	}
	return nil
}

func submitMySQLWholeRecoveryWorker(ctx context.Context, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) error {
	if e := verifyMySQLWholeRecoveryNamespacePolicyAt("/"); e != nil {
		return e
	}
	j, e := readMySQLJob(c.JobID)
	if e != nil || !validMySQLWholeRecoveryController(c, j) || c.Attempts[len(c.Attempts)-1] != a {
		return errors.New("原恢复派发与最新工作意图不符")
	}
	properties, e := mysqlWholeRecoveryWorkerProperties(j.Operation.Server.ID)
	if e != nil {
		return e
	}
	args := []string{"--quiet", "--no-block", "--no-ask-password", "--unit=" + mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID), "--description=panel mysql restore recovery " + mysqlWholeRecoveryWorkInput(c, a)}
	for _, p := range properties {
		args = append(args, "--property="+p)
	}
	args = append(args, "--setenv=PATH=/usr/bin:/bin", "--setenv=LANG=C", "--setenv=LC_ALL=C", "--setenv=HOME=/nonexistent", "--setenv=GOMEMLIMIT=128MiB", c.Program, "--mysql-restore-recovery-worker", c.JobID+":"+a.ID)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = io.Discard, io.Discard, time.Second
	return cmd.Run()
}

// GET and repeated POSTs must remain observation-only even while the original
// worker owns the controller/instance locks. A changed request ID does NOT
// imply permission to resume. That needs the exact last worker identity.
func existingMySQLWholeRecoveryRequestAt(ctx context.Context, base string, j mysqlJob, req MySQLWholeRecoveryRequest, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, bool, error) {
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if errors.Is(e, os.ErrNotExist) {
		return MySQLWholeRecoveryWorkStatus{}, false, nil
	}
	if e != nil {
		return MySQLWholeRecoveryWorkStatus{}, true, e
	}
	for _, a := range c.Attempts {
		if a.Request.ID == req.ID {
			if a.Request != req {
				return MySQLWholeRecoveryWorkStatus{}, true, errors.New("原恢复请求ID载荷变化")
			}
			s, e := inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, a, observe)
			return s, true, e
		}
	}
	if req.AfterWorker == "" {
		s, e := inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, c.Attempts[len(c.Attempts)-1], observe)
		return s, true, e
	}
	return MySQLWholeRecoveryWorkStatus{}, false, nil
}

func InspectMySQLWholeRecoveryWorker(ctx context.Context, id string) (MySQLWholeRecoveryWorkStatus, error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原恢复工作检查只接受本机root与原任务ID")
	}
	if e := ctx.Err(); e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	j, e := readMySQLJob(id)
	if e != nil || !validDatabaseRestoreOperation(j.Operation) || !core.WholeInstanceDatabaseRestore(j.Operation.Restore) || !core.ValidDatabaseRestoreRuntime(j.Operation.RestoreRuntime) {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原恢复任务不可完整核对")
	}
	return inspectMySQLWholeRecoveryWithOriginalResultAt(ctx, mysqlWholeRecoveryWorkers, managedMySQLMaintenanceFS(), j, observeMySQLWholeRecoveryWorker)
}

// Normal restore/abort may have already closed its data without ever creating
// an independent recovery marker. Read that ORIGINAL authority; do not create
// a recovery, relabel a normal result as an old worker, or rescan later SQL.
func inspectMySQLWholeRecoveryWithOriginalResultAt(ctx context.Context, base string, fs mysqlMaintenanceAuthorityFS, j mysqlJob, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, error) {
	s, e := inspectMySQLWholeRecoveryWorkerAt(ctx, base, j, observe)
	if e != nil || j.Recovery != nil || s.WorkerID != "" || s.Recovery.State != "not_started" {
		return s, e
	}
	if e = ctx.Err(); e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	if result, err := observeMySQLWholeNoWorkAt(fs, j.Operation); err == nil {
		return core.ProjectDatabaseRestoreOriginalResult(j.Operation, result)
	} else if !errors.Is(err, os.ErrNotExist) {
		return MySQLWholeRecoveryWorkStatus{}, err
	}
	if j.Result.RestoreNoWork != nil {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原正常未开始结案缺少持久证明")
	}
	if j.Result.RestoreCleanup != nil || j.Result.State == core.DatabaseRestoreCleanupPending {
		result, err := observeMySQLRestoreCleanupResultAt(ctx, fs, j.Operation)
		if err != nil {
			return MySQLWholeRecoveryWorkStatus{}, err
		}
		return core.ProjectDatabaseRestoreOriginalResult(j.Operation, result)
	}
	return s, nil
}

func inspectMySQLWholeRecoveryRequestAt(ctx context.Context, base string, j mysqlJob, request string, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, error) {
	if e := ctx.Err(); e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	if !core.ValidID(request) {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原恢复请求ID无效")
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	for _, a := range c.Attempts {
		if a.Request.ID == request {
			return inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, a, observe)
		}
	}
	return MySQLWholeRecoveryWorkStatus{}, os.ErrNotExist
}

func InspectMySQLWholeRecoveryRequest(ctx context.Context, id, request string) (MySQLWholeRecoveryWorkStatus, error) {
	if os.Geteuid() != 0 || !core.ValidID(id) || !core.ValidID(request) {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原恢复请求检查只接受root与固定job/request")
	}
	j, e := readMySQLJob(id)
	if e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	if !validDatabaseRestoreOperation(j.Operation) || !core.WholeInstanceDatabaseRestore(j.Operation.Restore) || !core.ValidDatabaseRestoreRuntime(j.Operation.RestoreRuntime) {
		return MySQLWholeRecoveryWorkStatus{}, errors.New("原恢复操作缺少完整安装绑定")
	}
	return inspectMySQLWholeRecoveryRequestAt(ctx, mysqlWholeRecoveryWorkers, j, request, observeMySQLWholeRecoveryWorker)
}

func StartMySQLWholeRecoveryWorker(ctx context.Context, id string, req MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error) {
	var empty MySQLWholeRecoveryWorkStatus
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return empty, errors.New("原恢复工作只接受本机root与原任务ID")
	}
	j, e := readMySQLJob(id)
	if e != nil || !validDatabaseRestoreOperation(j.Operation) || !core.WholeInstanceDatabaseRestore(j.Operation.Restore) || !core.ValidDatabaseRestoreRuntime(j.Operation.RestoreRuntime) || !validMySQLWholeRecoveryRequest(req, j) {
		return empty, errors.New("原恢复工作请求与完整原操作不符")
	}
	if s, e := wholeRecoveryStatus(j); e != nil {
		return empty, e
	} else if s.State == "recovered" {
		return inspectMySQLWholeRecoveryWorkerAt(ctx, mysqlWholeRecoveryWorkers, j, observeMySQLWholeRecoveryWorker)
	}
	if s, found, e := existingMySQLWholeRecoveryRequestAt(ctx, mysqlWholeRecoveryWorkers, j, req, observeMySQLWholeRecoveryWorker); found || e != nil {
		return s, e
	}
	lease, e := mysqlRestoreProtocolLease(j.Operation)
	if e != nil {
		return empty, e
	}
	defer lease.Close()
	admission, e := lockMySQLJobAdmissionAt(mysqlJobs, id)
	if e != nil {
		return empty, e
	}
	defer admission.Close()
	fs := managedMySQLWholeRestoreLifecycleFS()
	unlock, e := lockMySQLWholePreparationAt(fs.Data.Authority, j.Operation.Server.ID)
	if e != nil {
		return empty, e
	}
	defer unlock()
	j, e = readMySQLJob(id)
	if e != nil || !validMySQLWholeRecoveryRequest(req, j) {
		return empty, errors.New("原恢复准入期间任务变化")
	}
	fence := func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, id) }
	j, e = prepareMySQLWholeRecoveryJobAt(ctx, fs.Data.Authority, j, fence)
	if e != nil {
		return empty, e
	}
	// Only create fixed private record leaves. Existing directories are never
	// chmod'ed or adopted to make a sandbox pass. Backups and native state stay RO.
	for _, dir := range []string{mysqlOverwrites, mysqlRestoreMaintenanceGuards, mysqlRestoreRehearsalPlans, mysqlRestoreEnvironments, mysqlRehearsals, mysqlWholeRecoveryWorkers} {
		if e = ensureMySQLMaintenanceManagedDirectoryAt(dir); e != nil {
			return empty, e
		}
	}
	return startMySQLWholeRecoveryWorkerAt(ctx, mysqlWholeRecoveryWorkers, j, req, fence, observeMySQLWholeRecoveryWorker, submitMySQLWholeRecoveryWorker)
}

func requireMySQLWholeRecoveryWorker(ctx context.Context, j mysqlJob, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerIdentity, error) {
	var none mysqlWholeRecoveryWorkerIdentity
	if e := verifyMySQLWholeRecoveryNamespacePolicyAt("/"); e != nil {
		return none, e
	}
	if os.Geteuid() != 0 || !validMySQLWholeRecoveryController(c, j) {
		return none, errors.New("原恢复工作只允许运行在已绑定root单元")
	}
	p, e := mysqlWholeRecoverySystemdProperties(ctx, c, a)
	if e != nil {
		return none, e
	}
	v, e := mysqlWholeRecoveryViewFromProperties(p, c, a, j.Operation.Server.ID, func() (bool, error) { return false, errors.New("活动工作不能借用空控制组证明") })
	if e != nil || !v.Active || p["MainPID"] != strconv.Itoa(os.Getpid()) || !core.ValidID(p["InvocationID"]) || os.Getenv("INVOCATION_ID") != p["InvocationID"] {
		return none, errors.New("原恢复实际PID或Invocation不属于原单元")
	}
	unit := mysqlWholeRecoveryWorkerUnit(c.JobID, a.ID)
	raw, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || strings.TrimSpace(string(raw)) != "0::/system.slice/"+unit {
		return none, errors.New("原恢复实际控制组变化")
	}
	program, e := os.Readlink("/proc/self/exe")
	if e != nil || program != c.Program {
		return none, errors.New("原恢复实际程序路径变化")
	}
	sha, e := verifiedRuntimeFileSHA(program)
	if e != nil || sha != c.ProgramSHA {
		return none, errors.New("原恢复实际程序摘要变化")
	}
	raw, e = os.ReadFile("/proc/self/status")
	if e != nil {
		return none, e
	}
	for _, line := range []string{"CapEff:\t" + mysqlWholeRecoveryProcCapabilities + "\n", "CapBnd:\t" + mysqlWholeRecoveryProcCapabilities + "\n", "CapAmb:\t0000000000000000\n", "NoNewPrivs:\t1\n"} {
		if !strings.Contains(string(raw), line) {
			return none, errors.New("原恢复实际能力范围变化")
		}
	}
	for path, ro := range map[string]bool{"/var/lib/panel-executor": true, mysqlRoot: true, "/opt/panel": true, mysqlBackups: true, filepath.Dir(program): true} {
		if e = mysqlWholeRecoveryMountAccess(path, ro); e != nil {
			return none, e
		}
	}
	for _, path := range mysqlWholeRecoveryWritablePaths(j.Operation.Server.ID) {
		if e = mysqlWholeRecoveryMountAccess(path, false); e != nil {
			return none, e
		}
	}
	for _, path := range mysqlWholeRecoveryNoExecPaths(j.Operation.Server.ID) {
		var st unix.Statfs_t
		if e = unix.Statfs(path, &st); e != nil || st.Flags&unix.ST_NOEXEC == 0 {
			return none, errors.New("原恢复可写子挂载或私有状态缺少实际NOEXEC")
		}
	}
	for _, ns := range []string{"net", "mnt"} {
		self, e1 := os.Readlink("/proc/self/ns/" + ns)
		host, e2 := os.Readlink("/proc/1/ns/" + ns)
		if e1 != nil || e2 != nil || (self == host) != (ns == "net") {
			return none, errors.New("原恢复实际网络或挂载空间与固定范围不符")
		}
	}
	group := "/sys/fs/cgroup/system.slice/" + unit + "/"
	for file, want := range map[string]string{"memory.high": "201326592", "memory.max": "268435456", "memory.swap.max": "0", "pids.max": "64"} {
		raw, e = readModuleProcFile(group+file, 8192)
		if e != nil || strings.TrimSpace(string(raw)) != want {
			return none, errors.New("原恢复实际内核预算变化")
		}
	}
	raw, e = readModuleProcFile(group+"cpu.max", 8192)
	f := strings.Fields(string(raw))
	if e != nil || len(f) != 2 || f[0] != f[1] || f[0] == "0" || f[0] == "max" {
		return none, errors.New("原恢复实际CPU预算变化")
	}
	ticks, e := moduleProcessStart("/proc", os.Getpid())
	if e != nil {
		return none, e
	}
	return mysqlWholeRecoveryWorkerIdentity{PID: os.Getpid(), StartTicks: ticks, Invocation: p["InvocationID"]}, nil
}

func mysqlWholeRecoveryMountAccess(path string, ro bool) error {
	var st unix.Statfs_t
	if e := unix.Statfs(path, &st); e != nil || (st.Flags&unix.ST_RDONLY != 0) != ro {
		return errors.New("原恢复实际文件系统写入范围变化")
	}
	return nil
}

// Some systemd/kernel combinations can retain IPAddressDeny properties while
// declining to attach their filter. Before any recovery SQL, prove local .1
// traffic AND denial of a second, owned listening address. Never contact an
// external host, accept ECONNREFUSED as filtering, or weaken the fixed rule.
func verifyMySQLWholeRecoveryNetwork(ctx context.Context) error {
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var lc net.ListenConfig
	allowed, e := lc.Listen(bounded, "tcp4", "127.0.0.1:0")
	if e != nil {
		return errors.New("原恢复回环准入无法核对")
	}
	defer allowed.Close()
	denied, e := lc.Listen(bounded, "tcp4", "127.0.0.2:0")
	if e != nil {
		return errors.New("原恢复拒绝范围无法建立自有核对端点")
	}
	defer denied.Close()
	challenge := core.ID()
	served := make(chan error, 1)
	go func() {
		_ = allowed.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		conn, e := allowed.Accept()
		if e == nil {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, e = io.WriteString(conn, challenge)
			conn.Close()
		}
		served <- e
	}()
	dial := net.Dialer{Timeout: time.Second}
	conn, e := dial.DialContext(bounded, "tcp4", allowed.Addr().String())
	if e != nil {
		allowed.Close()
		<-served
		return errors.New("原应用认证所需回环TCP不可用")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	raw := make([]byte, len(challenge))
	_, e = io.ReadFull(conn, raw)
	conn.Close()
	if serveErr := <-served; e != nil || serveErr != nil || string(raw) != challenge {
		return errors.New("原恢复回环自有端点未完整核对")
	}
	conn, e = dial.DialContext(bounded, "tcp4", denied.Addr().String())
	if e == nil {
		conn.Close()
		return errors.New("原恢复实际IP过滤未生效，未执行SQL")
	}
	var ne net.Error
	if bounded.Err() != nil || !errors.Is(e, unix.EPERM) && !errors.Is(e, unix.EACCES) && (!errors.As(e, &ne) || !ne.Timeout()) {
		return errors.New("原恢复拒绝范围没有明确过滤证明")
	}
	return nil
}

func RunMySQLWholeRecoveryWorker(ctx context.Context, pair string) error {
	parts := strings.Split(pair, ":")
	if os.Geteuid() != 0 || len(parts) != 2 || !core.ValidID(parts[0]) || !core.ValidID(parts[1]) {
		return errors.New("原恢复工作进程只接受root与原job:worker")
	}
	j, e := readMySQLJob(parts[0])
	if e != nil {
		return e
	}
	c, e := readMySQLWholeRecoveryControllerAt(mysqlWholeRecoveryWorkers, j)
	if e != nil {
		return e
	}
	a := c.Attempts[len(c.Attempts)-1]
	if a.ID != parts[1] {
		return errors.New("迟到恢复工作已经被明确接续")
	}
	// Hold the installed package through the FINAL receipt, including the
	// interval after the inner recovery has released its instance/archive locks.
	installed, e := mysqlRestoreProtocolLease(j.Operation)
	if e != nil {
		return e
	}
	defer installed.Close()
	identity, e := requireMySQLWholeRecoveryWorker(ctx, j, c, a)
	if e != nil {
		return e
	}
	if e = verifyMySQLWholeRecoveryNetwork(ctx); e != nil {
		return e
	}
	load := func() (mysqlJob, error) { return readMySQLJob(c.JobID) }
	check := func(cctx context.Context) error {
		current, e := load()
		if e != nil || !sameOverwriteOperation(current.Operation, j.Operation) {
			return errors.New("原恢复工作租约中的任务变化")
		}
		now, e := requireMySQLWholeRecoveryWorker(cctx, current, c, a)
		if e != nil || now != identity {
			return errors.New("原恢复工作实际进程身份变化")
		}
		return nil
	}
	return runMySQLWholeRecoveryWorkerAt(ctx, mysqlWholeRecoveryWorkers, j, a.ID, identity, load, check, func(cctx context.Context) (MySQLWholeRestoreRecoveryStatus, error) {
		return RecoverMySQLWholeRestore(cctx, c.JobID)
	})
}
