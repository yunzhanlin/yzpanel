//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func stoppedRestoreDispatch(props map[string]string) bool {
	if props["LoadState"] == "not-found" {
		return true
	}
	return props["LoadState"] == "loaded" && (props["ActiveState"] == "inactive" || props["ActiveState"] == "failed") && props["MainPID"] == "0" && props["ControlPID"] == "0" && (props["Job"] == "0" || props["Job"] == "" || strings.HasPrefix(props["Job"], "0 "))
}
func recoverUnstartedDatabaseRestores(ctx context.Context) error {
	root, e := importRoot(mysqlJobs)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	entries, e := os.ReadDir(mysqlJobs)
	if e != nil {
		return e
	}
	failures := []error{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return errors.Join(append(failures, e)...)
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !core.ValidID(id) {
			failures = append(failures, errors.New("数据库任务目录含未知记录"))
			continue
		}
		job, e := readMySQLJob(id)
		if e != nil {
			failures = append(failures, e)
			continue
		}
		if job.Operation.Action != "restore_database" || job.Operation.Restore == nil || job.Result.State == "succeeded" {
			continue
		}
		needsReconcile, reconcileErr := failedRestorePreparationNeedsReconcileAt(mysqlRestoreRehearsalPlans, job)
		if reconcileErr != nil {
			failures = append(failures, reconcileErr)
			continue
		}
		if !needsReconcile {
			continue
		}
		if !validDatabaseRestoreOperation(job.Operation) {
			failures = append(failures, errors.New("原恢复任务参数不可核对"))
			continue
		}
		if _, e = readOverwriteJournal(mysqlOverwrites, id); e == nil {
			continue
		} else if !errors.Is(e, os.ErrNotExist) {
			failures = append(failures, e)
			continue
		}
		if e = recoverUnstartedRestore(ctx, job); e != nil {
			failures = append(failures, e)
		}
	}
	return errors.Join(failures...)
}
func recoverUnstartedRestore(ctx context.Context, observed mysqlJob) error {
	op := observed.Operation
	if core.WholeInstanceDatabaseRestore(op.Restore) {
		return recoverManagedMySQLWholeNoWork(ctx, op)
	}
	root, e := importRoot(mysqlJobs)
	if e != nil {
		return e
	}
	defer root.Close()
	lock, e := openRootPathNoLinks(root, op.Server.ID+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	info, e := lock.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e != nil {
		return e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return nil
		}
		return e
	}
	job, e := readMySQLJob(op.JobID)
	if e != nil {
		return e
	}
	if !sameOverwriteOperation(job.Operation, op) {
		return errors.New("原未启动恢复任务载荷已变化")
	}
	if _, e = readOverwriteJournal(mysqlOverwrites, op.JobID); e == nil {
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	intent, intentErr := readMySQLRestorePreparationAt(mysqlRestoreRehearsalPlans, op.JobID)
	if intentErr == nil {
		if !sameOverwriteOperation(intent.Operation, op) {
			return errors.New("原采集意图与未启动任务不符")
		}
		if e = restorePreparationAttemptAbsent(mysqlRehearsals, intent); e != nil {
			return e
		}
	} else if !errors.Is(intentErr, os.ErrNotExist) {
		return intentErr
	}
	unit := "panel-mysql-job@" + op.JobID + ".service"
	raw, e := RunCommand(ctx, "/usr/bin/systemctl", "show", unit, "--property=LoadState,ActiveState,MainPID,ControlPID,Job,Slice,ControlGroup")
	if e != nil {
		return e
	}
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			props[k] = v
		}
	}
	if !stoppedRestoreDispatch(props) {
		return nil
	}
	if empty, e := databaseRestoreDispatchCgroupsEmpty(ctx, unit, props); e != nil || !empty {
		return errors.New("原恢复派发仍有控制组状态，未结案")
	}
	plan, e := readRestoreRehearsalPlanAt(mysqlRestoreRehearsalPlans, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(plan.Operation, op) {
			return errors.New("原未启动计划与任务不符")
		}
		if _, e = os.Lstat(filepath.Join(mysqlRehearsals, plan.Request.AttemptID)); !errors.Is(e, os.ErrNotExist) {
			return errors.New("无完整守卫但存在演练状态，未当作未启动")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, suffix := range []string{".sql", ".json"} {
		if _, e = os.Lstat(filepath.Join(mysqlBackups, op.Server.ID, op.JobID+suffix)); !errors.Is(e, os.ErrNotExist) {
			return errors.New("无完整守卫但存在操作前归档状态，未猜测未执行")
		}
	}
	actual, e := readLifecycleDatabase(op.Server, op.Database.ID)
	if e != nil {
		return e
	}
	if !sameLifecycleDatabase(actual, *op.PreviousDatabase) {
		return errors.New("未启动任务的原数据库修订已变化，未发布就绪")
	}
	if e = closeUnstartedRestorePreparationAt(mysqlRestoreRehearsalPlans, op); e != nil {
		return e
	}
	if job.Result.State == "failed" && job.Result.DatabaseStatus == "ready" {
		return nil // Preserve the original failure and job bytes after fenced closure.
	}
	job.Result.State = "failed"
	job.Result.DatabaseStatus = "ready"
	job.Result.Error = "原派发已停止且未进入持久恢复守卫；没有执行数据替换。请新建恢复任务。"
	job.Result.Steps = append(job.Result.Steps, core.Step{Time: core.Now(), Message: "独立恢复核对原进程/派发/cgroup已终止、完整守卫和私有执行状态不存在、原清单未变；结案而不重放SQL"})
	return writeJSON(filepath.Join(mysqlJobs, op.JobID+".json"), job)
}

func databaseRestoreDispatchCgroupPaths(unit string, props map[string]string) ([]string, error) {
	id := strings.TrimSuffix(strings.TrimPrefix(unit, "panel-mysql-job@"), ".service")
	if !core.ValidID(id) || unit != "panel-mysql-job@"+id+".service" {
		return nil, errors.New("原恢复任务控制组身份无效")
	}
	direct := "system.slice/" + unit
	template := "system.slice/system-panel\\x2dmysql\\x2djob.slice/" + unit
	if props["Slice"] != "system.slice" && props["Slice"] != "system-panel\\x2dmysql\\x2djob.slice" && props["LoadState"] != "not-found" {
		return nil, errors.New("原恢复服务的slice已变化，未假定控制组为空")
	}
	if group := props["ControlGroup"]; group != "" && group != "/"+direct && group != "/"+template {
		return nil, errors.New("原恢复服务控制组路径不匹配")
	}
	return []string{direct, template}, nil
}
func databaseRestoreDispatchCgroupsEmpty(ctx context.Context, unit string, props map[string]string) (bool, error) {
	paths, e := databaseRestoreDispatchCgroupPaths(unit, props)
	if e != nil {
		return false, e
	}
	root, e := os.OpenRoot("/sys/fs/cgroup")
	if e != nil {
		return false, e
	}
	defer root.Close()
	if _, e = root.Stat("cgroup.controllers"); e != nil {
		return false, e
	}
	for _, name := range paths {
		if _, e = root.Lstat(name); errors.Is(e, os.ErrNotExist) {
			continue
		} else if e != nil {
			return false, e
		}
		empty, count := true, 0
		e = fs.WalkDir(root.FS(), name, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			count++
			if count > 2048 || d.Type()&os.ModeSymlink != 0 {
				return errors.New("恢复控制组树异常或超限")
			}
			if !d.IsDir() && d.Name() == "cgroup.procs" {
				f, err := root.Open(path)
				if err != nil {
					return err
				}
				raw, err := io.ReadAll(io.LimitReader(f, 65537))
				f.Close()
				if err != nil {
					return err
				}
				if len(raw) > 65536 {
					return errors.New("恢复控制组进程清单超限")
				}
				if strings.TrimSpace(string(raw)) != "" {
					empty = false
				}
			}
			return nil
		})
		if e != nil || !empty {
			return empty, e
		}
	}
	return true, nil
}
