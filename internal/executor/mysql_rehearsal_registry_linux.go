//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func mysqlRehearsalRoot(base string) (*os.Root, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errors.New("演练登记根目录无效")
	}
	// The installation's executor state parent is service-readable 0750;
	// this registry itself must still be root-private. Never chmod either
	// an existing shared parent or an unexpectedly permissive private leaf.
	parent, err := openMariaDBCredentialRoot(filepath.Dir(base))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err = unix.Mkdirat(int(parent.Fd()), filepath.Base(base), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return importRoot(base)
}

// Admission is common to every attempt, not to an individual original instance.
// Runtime mutations acquire their exclusive lifecycle lock first; setup/stop
// acquire lifecycle(shared) -> admission -> attempt. Checkers never create files.
var errMySQLRehearsalAdmissionBusy = errors.New("隔离演练正在准入或停止；保留原尝试并稍后核对")

func lockMySQLRehearsalAdmission(base string, write bool) (*os.File, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errors.New("演练登记根目录无效")
	}
	var root *os.Root
	var err error
	if write {
		root, err = mysqlRehearsalRoot(base)
	} else {
		root, err = importRoot(base)
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	flags, mode := os.O_RDONLY, syscall.LOCK_SH
	if write {
		flags, mode = os.O_RDWR|os.O_CREATE, syscall.LOCK_EX
	}
	f, err := openRootPathNoLinks(root, "admission.lock", flags|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil {
		f.Close()
		return nil, errors.New("演练全局准入锁归属异常")
	}
	if err = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, errMySQLRehearsalAdmissionBusy
		}
		return nil, fmt.Errorf("隔离演练准入锁无法核对：%w", err)
	}
	return f, nil
}

// A normal restore must not abort its maintenance guard because a background
// checker or another writer briefly holds admission. Setup, stop, fixed cleanup
// and cleanup dispatch wait; reference/status readers remain nonblocking. A busy
// writer is not a failed recovery; a real safety error still returns immediately.
// Acquiring this lock never skips the existing full registry/unit slot checks.
func waitMySQLRehearsalAdmission(ctx context.Context, base string) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var last error
	for {
		if err := wait.Err(); err != nil {
			return nil, errors.Join(last, err)
		}
		f, err := lockMySQLRehearsalAdmission(base, true)
		if !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
			return f, err
		}
		last = err
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
			return nil, errors.Join(err, wait.Err())
		case <-timer.C:
		}
	}
}

func rehearsalUnitName(id string) string { return "panel-mysql-rehearsal-" + id + ".service" }

func parseMySQLRehearsalActiveUnits(raw string) (map[string]bool, error) {
	units := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(f[0], "panel-mysql-rehearsal-"), ".service")
		if len(f) < 4 || !core.ValidID(id) || f[0] != rehearsalUnitName(id) || f[1] != "loaded" || f[2] != "activating" && f[2] != "active" && f[2] != "deactivating" || units[f[0]] || len(units) >= 1000 {
			return nil, errors.New("无法完整核对实际隔离演练单元清单")
		}
		units[f[0]] = true
	}
	return units, nil
}

func activeMySQLRehearsalUnits(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", "--state=activating,active,deactivating", "panel-mysql-rehearsal-*.service")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	out := &boundedBuffer{max: 65536}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, io.Discard, time.Second
	if err := cmd.Run(); err != nil || out.truncated {
		return nil, errors.New("实际隔离演练单元枚举失败，未放行新演练或版本替换")
	}
	return parseMySQLRehearsalActiveUnits(out.String())
}

// A pre-publication directory is ignorable only when it contains no intent or
// credential and no service/runtime/state path. Symlinks/broken files are errors.
func unpublishedMySQLRehearsal(dir string, id string) error {
	root, err := openPrivateBackupRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := root.ReadDir(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	for _, e := range entries {
		if e.Name() != "attempt.lock" {
			return errors.New("演练缺失意图但存在旧文件，拒绝猜测归属")
		}
		f, err := openPrivateBackupFile(root, e.Name())
		if err != nil {
			return err
		}
		f.Close()
	}
	for _, p := range []string{"/run/panel-mysql-rehearsal-" + id, "/var/lib/panel-mysql-rehearsal-" + id, "/var/lib/private/panel-mysql-rehearsal-" + id} {
		if _, err = os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return errors.New("未发布演练存在未知状态目录，未放行替换")
		}
	}
	return nil
}

func readMySQLRehearsalRegistry(base string) ([]mysqlRehearsalRecord, error) {
	root, err := openPrivateBackupRoot(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entries, err := root.ReadDir(10002)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 10001 {
		return nil, errors.New("演练登记过多，无法完成保护检查")
	}
	records := []mysqlRehearsalRecord{}
	for _, e := range entries {
		if e.Name() == "admission.lock" {
			f, err := openPrivateBackupFile(root, e.Name())
			if err != nil {
				return nil, err
			}
			f.Close()
			continue
		}
		if !core.ValidID(e.Name()) {
			return nil, errors.New("演练登记含未知条目")
		}
		child, err := openPrivateBackupChild(root, e.Name())
		if err != nil {
			return nil, err
		}
		child.Close()
		dir := filepath.Join(base, e.Name())
		rec, err := readMySQLRehearsalRecord(dir)
		if errors.Is(err, os.ErrNotExist) {
			if err = unpublishedMySQLRehearsal(dir, e.Name()); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if rec.Request.AttemptID != e.Name() {
			return nil, errors.New("演练登记路径与原尝试不符")
		}
		cleanup, err := readMySQLRehearsalCleanup(dir, rec)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if cleanup != nil {
			rec.cleanupPhase = cleanup.Phase
			if cleanup.Phase == "completed" {
				p, _ := planMySQLRehearsal(rec.Request)
				if err = validateMySQLRehearsalCleanupAbsent(mysqlRehearsalNativeFS(), p, dir, *cleanup); err != nil {
					return nil, err
				}
			}
		}
		rec.workerUnits, rec.workerPending, err = registeredMySQLCleanupWorkers(context.Background(), dir, rec, cleanup)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, nil
}

func checkMySQLRehearsalSlot(records []mysqlRehearsalRecord, units map[string]bool, current string) error {
	// A lost response, failed observer or missing handle does not erase a synced
	// intent. Explicit stop must establish quiescence before freeing this slot.
	for _, r := range records {
		if r.Request.AttemptID != current && (r.Phase != "stopped" || r.cleanupPhase != "" && r.cleanupPhase != "completed" || r.workerPending) {
			return errors.New("另一个原隔离演练尚未确认停止，未启动第二个实例")
		}
	}
	if len(units) != 0 {
		return errors.New("实际隔离演练单元仍运行或启动/停止中，未启动第二个实例")
	}
	return nil
}

func admitMySQLRehearsalSlot(ctx context.Context, base, current string) error {
	records, err := readMySQLRehearsalRegistry(base)
	if err != nil {
		return err
	}
	units, err := activeMySQLRehearsalUnits(ctx)
	if err != nil {
		return err
	}
	workers, err := activeMySQLCleanupUnits(ctx)
	if err != nil {
		return err
	}
	if len(workers) > 0 {
		return errors.New("原独立清理进程仍活跃，未启动第二个演练")
	}
	return checkMySQLRehearsalSlot(records, units, current)
}

func mysqlRehearsalReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	records, err := readMySQLRehearsalRegistry(base)
	if err != nil {
		return nil, err
	}
	units, err := activeMySQLRehearsalUnits(ctx)
	if err != nil {
		return nil, err
	}
	workers, err := activeMySQLCleanupUnits(ctx)
	if err != nil {
		return nil, err
	}
	knownWorkers := map[string]bool{}
	known := map[string]bool{}
	out := []core.RuntimeReference{}
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, _ := planMySQLRehearsal(r.Request)
		workerLive := false
		for _, unit := range r.workerUnits {
			knownWorkers[unit] = true
			if workers[unit] {
				workerLive = true
			}
		}
		known[p.Unit] = true
		if units[p.Unit] {
			if _, e := mysqlRehearsalProperties(ctx, p); e != nil {
				return nil, e
			}
		}
		if release != "" && r.Request.Server.ReleaseID != release {
			continue
		}
		state := r.Phase
		if r.workerPending || workerLive {
			state = "cleanup_worker_pending"
		}
		if r.cleanupPhase != "" && r.cleanupPhase != "completed" {
			state = "cleanup_" + r.cleanupPhase
		}
		if state == "stopped" {
			empty, e := mysqlRehearsalCgroupEmpty(ctx, p)
			if e != nil {
				return nil, e
			}
			if units[p.Unit] || !empty {
				state = "stopped_with_live_unit"
			} else {
				continue
			}
		}
		out = append(out, core.RuntimeReference{Kind: "mysql_rehearsal", ID: r.Request.AttemptID, Name: r.Request.Database.Name + " · 恢复演练", State: state})
	}
	for unit := range units {
		if !known[unit] {
			return nil, fmt.Errorf("实际演练单元 %s 缺少可信登记，未放行版本替换", unit)
		}
	}
	for unit := range workers {
		if !knownWorkers[unit] {
			return nil, fmt.Errorf("实际独立清理单元%s缺少可信登记，未放行替换", unit)
		}
	}
	return out, nil
}

// MainPID=0 alone is not quiescence. Check the fixed native service cgroup and
// descendants before releasing an intent, without polling every historic unit.
func mysqlRehearsalCgroupEmpty(ctx context.Context, p mysqlRehearsalPlan) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	id := strings.TrimSuffix(strings.TrimPrefix(p.Unit, "panel-mysql-rehearsal-"), ".service")
	_, _, cleanupUnit := parseMySQLCleanupUnit(p.Unit)
	_, _, maintenanceUnit := parseMySQLMaintenanceWorkerUnit(p.Unit)
	_, _, recoveryUnit := parseMySQLWholeRecoveryWorkerUnit(p.Unit)
	if (!core.ValidID(id) || p.Unit != rehearsalUnitName(id)) && !cleanupUnit && !maintenanceUnit && !recoveryUnit {
		return false, errors.New("演练控制组身份无效")
	}
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return false, err
	}
	defer root.Close()
	if _, err = root.Stat("cgroup.controllers"); err != nil {
		return false, errors.New("无法核对统一控制组中的隔离演练进程")
	}
	name := "system.slice/" + p.Unit
	if _, err = root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	empty, entries := true, 0
	err = fs.WalkDir(root.FS(), name, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		entries++
		if entries > 2048 || d.Type()&os.ModeSymlink != 0 {
			return errors.New("演练控制组树异常或超限")
		}
		if !d.IsDir() && d.Name() == "cgroup.procs" {
			f, err := root.Open(path)
			if err != nil {
				return err
			}
			raw, err := io.ReadAll(io.LimitReader(f, 65537))
			f.Close()
			if err != nil || len(raw) > 65536 {
				return errors.New("演练控制组进程清单不可完整核对")
			}
			if strings.TrimSpace(string(raw)) != "" {
				empty = false
			}
		}
		return nil
	})
	// A successfully stopped native cgroup may be removed while it is observed.
	if errors.Is(err, os.ErrNotExist) {
		if _, e := root.Lstat(name); errors.Is(e, os.ErrNotExist) {
			return true, nil
		}
	}
	return empty, err
}

func mysqlRehearsalCgroupBudget(ctx context.Context, p mysqlRehearsalPlan) (map[string]string, error) {
	values := map[string]string{}
	id := strings.TrimSuffix(strings.TrimPrefix(p.Unit, "panel-mysql-rehearsal-"), ".service")
	if !core.ValidID(id) || p.Unit != rehearsalUnitName(id) {
		return nil, errors.New("演练资源控制组身份无效")
	}
	for _, file := range []string{"memory.max", "memory.high", "memory.swap.max", "pids.max", "cpu.max"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := readModuleProcFile("/sys/fs/cgroup/system.slice/"+p.Unit+"/"+file, 8192)
		if err != nil {
			return nil, errors.New("无法读取隔离演练的真实内核资源限额")
		}
		values[file] = strings.TrimSpace(string(raw))
	}
	for file, want := range map[string]string{"memory.max": "402653184", "memory.high": "335544320", "memory.swap.max": "0", "pids.max": "64"} {
		if values[file] != want {
			return nil, errors.New("隔离演练实际内核限额变化，未放行导入")
		}
	}
	fields := strings.Fields(values["cpu.max"])
	if len(fields) != 2 {
		return nil, errors.New("隔离演练实际CPU限额无效")
	}
	quota, e := strconv.ParseUint(fields[0], 10, 64)
	period, f := strconv.ParseUint(fields[1], 10, 64)
	if e != nil || f != nil || quota == 0 || quota != period {
		return nil, errors.New("隔离演练实际CPU预算变化，未放行导入")
	}
	return values, nil
}

func CheckMySQLRehearsals(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("隔离演练检查仅允许本机 root")
	}
	recoveries, err := mysqlWholeRecoveryReferencesAt(ctx, mysqlJobs, "")
	if err != nil {
		return err
	}
	if len(recoveries) != 0 {
		return errors.New("原整实例独立恢复尚未结案，保留当前安装程序")
	}
	admins, err := mysqlMaintenanceAdminReferencesAt(ctx, mysqlRestoreMaintenanceGuards, "")
	if err != nil {
		return err
	}
	workers, err := mysqlMaintenanceWorkerReferencesAt(ctx, mysqlRestoreMaintenanceGuards, "")
	if err != nil {
		return err
	}
	if len(admins) > 0 || len(workers) > 0 {
		return errors.New("原管理员或独立清理工作进程尚未结案，保留原程序")
	}
	guards, guardErr := mysqlReplacementReferencesAt(mysqlOverwrites, "")
	if guardErr != nil {
		return guardErr
	}
	if len(guards) > 0 {
		return errors.New("原数据库替换恢复尚未完成，不能更新程序；请先核对原守卫")
	}
	// Do not initialize a missing registry or lock during a read-only check.
	lock, err := lockMySQLRehearsalAdmission(mysqlRehearsals, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		root, e := openPrivateBackupRoot(mysqlRehearsals)
		if e == nil {
			root.Close()
			return errors.New("演练登记已存在但全局准入锁缺失，未放行升级")
		}
		if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if lock != nil {
		defer lock.Close()
	}
	refs, err := mysqlRehearsalReferencesAt(ctx, mysqlRehearsals, "")
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		return errors.New("隔离恢复演练尚未确认停止，保留原程序并核对原尝试")
	}
	return nil
}
