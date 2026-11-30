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
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Only the root CLI selects this fixed filesystem. At seams are package-private
// for owned Linux fixtures; no HTTP request selects paths, SQL or a fence.
type mysqlMaintenanceAuthorityFS struct {
	State, Jobs, Guards, Overwrites, Config, Backups string
}

func managedMySQLMaintenanceFS() mysqlMaintenanceAuthorityFS {
	return mysqlMaintenanceAuthorityFS{"/var/lib/panel-executor", mysqlJobs, mysqlRestoreMaintenanceGuards, mysqlOverwrites, mysqlRoot, mysqlBackups}
}

type mysqlMaintenanceAuthority struct {
	CleanupBinding string                   `json:"cleanup_binding,omitempty"`
	Operation      core.DatabaseOperation   `json:"operation"`
	Database       core.Database            `json:"database"`
	Instance       mysqlManifest            `json:"instance"`
	JobState       string                   `json:"job_state"`
	JobStatus      string                   `json:"database_status"`
	JobBackup      core.DatabaseBackup      `json:"job_backup"`
	Journal        *mysqlOverwriteJournal   `json:"journal,omitempty"`
	Decision       mysqlMaintenanceDecision `json:"decision"`
	Binding        string                   `json:"binding"`
}

type MySQLMaintenanceCleanupStatus struct {
	JobID              string `json:"job_id"`
	AdministratorState string `json:"administrator_state"`
	AttemptID          string `json:"attempt_id,omitempty"`
	CleanupPhase       string `json:"cleanup_phase,omitempty"`
	Attempts           int    `json:"attempts"`
	Retired            bool   `json:"retired"`
	State              string `json:"state,omitempty"`
	WorkerID           string `json:"worker_id,omitempty"`
	Unit               string `json:"unit,omitempty"`
	WorkerState        string `json:"worker_state,omitempty"`
	ActiveState        string `json:"active_state,omitempty"`
	PlannedCleanupID   string `json:"planned_cleanup_id,omitempty"`
}

func mysqlMaintenancePrivateJSON(base, name string, max int64, out any) error {
	f, e := openMySQLMaintenancePrivateFileAt(base, name)
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil {
		return e
	}
	if int64(len(raw)) > max || decodeNginxGuardObject(raw, out) != nil {
		return errors.New("原维护授权清单格式不完整")
	}
	return nil
}

// Managed instance parents are root-owned 0750, traversable by their fixed
// service group. That is not permission to accept a public credential/job file:
// retain no-link ancestors and a regular root-only 0600, single-link leaf.
func openMySQLMaintenancePrivateFileAt(base, name string) (*os.File, error) {
	if filepath.Base(name) != name || name == "." || name == ".." {
		return nil, errors.New("固定私有文件名无效")
	}
	root, e := openMariaDBCredentialRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	fd, e := unix.Openat(int(root.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	info, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func sameMySQLMaintenanceManagedServer(m mysqlManifest, s core.DatabaseServer) bool {
	if !m.Ready || !core.ValidDatabaseServer(m.Server) {
		return false
	}
	actual := m.Server
	// Historic successful initialization kept its original creating label in
	// Root's ready manifest. Normalize only that exact known pair, without a write.
	if actual.Status == "creating" && s.Status == "running" {
		actual.Status = "running"
	}
	return actual == s
}

// This is a data-decision receipt, not a new observation of business rows. After
// access was reopened applications may have written new data. Cleanup must never
// re-import, fingerprint/replace those rows, or publish another Core revision.
func mysqlMaintenanceAuthorityDecision(a mysqlMaintenanceAuthority) mysqlMaintenanceDecision {
	phase, outcome, revision := "no_data_guard", "original_preserved", a.Operation.PreviousDatabase.Revision
	if a.Journal != nil {
		phase = a.Journal.Phase
		if phase == "completed" {
			outcome, revision = "committed", a.Operation.Database.Revision
		} else if mysqlWholeRestoreDataPreserved(*a.Journal) {
			outcome = "original_preserved"
		} else {
			outcome = "original_restored"
		}
	}
	image := struct {
		Format    int                    `json:"format"`
		Operation core.DatabaseOperation `json:"operation"`
		Phase     string                 `json:"phase"`
		Journal   *mysqlOverwriteJournal `json:"journal,omitempty"`
		Database  core.Database          `json:"database"`
	}{1, a.Operation, phase, a.Journal, a.Database}
	raw, _ := json.Marshal(image)
	return mysqlMaintenanceDecision{Outcome: outcome, Revision: revision, ImageSHA: core.Hash(string(raw))}
}

func readMySQLMaintenanceAuthorityAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlMaintenanceAuthority, error) {
	var a mysqlMaintenanceAuthority
	if !validDatabaseRestoreOperation(op) {
		return a, errors.New("原恢复操作身份无效")
	}
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return a, e
	}
	if job.Result.State == core.DatabaseRestoreCleanupPending {
		return readMySQLMaintenancePendingAuthorityAt(fs, op, job)
	}
	if !sameOverwriteOperation(job.Operation, op) || job.Result.DatabaseStatus != "ready" || job.Result.State != "failed" && job.Result.State != "succeeded" {
		return a, errors.New("原任务结果尚未完成独立结案，未清理管理员")
	}
	var instance mysqlManifest
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID), "instance.json", 64<<10, &instance); e != nil {
		return a, e
	}
	if !sameMySQLMaintenanceManagedServer(instance, op.Server) {
		return a, errors.New("原受管实例清单变化")
	}
	var db core.Database
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID, "databases"), op.Database.ID+".json", 64<<10, &db); e != nil {
		return a, e
	}
	db = normalizeLifecycleDatabase(db)
	a = mysqlMaintenanceAuthority{Operation: op, Database: db, Instance: instance, JobState: job.Result.State, JobStatus: job.Result.DatabaseStatus, JobBackup: job.Result.Backup}
	j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) || j.Restore == nil || overwriteRecoveryAction(j.Phase) != "none" || !core.SameDatabaseBackup(job.Result.Backup, j.Backup) {
			return a, errors.New("原数据守卫尚未完成或任务结果不匹配")
		}
		if j.Phase == "completed" {
			if job.Result.State != "succeeded" || job.Result.Error != "" || !sameLifecycleDatabase(db, op.Database) {
				return a, errors.New("原提交修订或成功结果变化")
			}
		} else if job.Result.State != "failed" || job.Result.Error == "" || !sameLifecycleDatabase(db, *op.PreviousDatabase) {
			return a, errors.New("原回滚修订或失败结果变化")
		}
		a.Journal = &j
	} else if !errors.Is(e, os.ErrNotExist) {
		return a, e
	} else if job.Result.State != "failed" || job.Result.Error == "" || job.Result.Backup.ID != "" || !sameLifecycleDatabase(db, *op.PreviousDatabase) {
		return a, errors.New("缺少原数据守卫，不能补造提交或回滚决定")
	}
	a.Decision = mysqlMaintenanceAuthorityDecision(a)
	body := a
	body.Binding = ""
	raw, _ := json.Marshal(body)
	a.Binding = core.Hash(string(raw))
	return a, nil
}

func mysqlMaintenanceDispatchProperties(ctx context.Context, id string) (map[string]string, error) {
	if !core.ValidID(id) {
		return nil, errors.New("原派发任务ID无效")
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(wait, "/usr/bin/systemctl", "show", "panel-mysql-job@"+id+".service", "--property=LoadState,ActiveState,MainPID,ControlPID,Job,Slice,ControlGroup")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	out := &boundedBuffer{max: 16 << 10}
	cmd.Stdout, cmd.Stderr = out, io.Discard
	if e := cmd.Run(); e != nil || out.truncated {
		return nil, errors.New("无法完整观察原数据库派发服务")
	}
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, errors.New("原派发观察格式不完整")
		}
		if _, seen := props[k]; seen {
			return nil, errors.New("原派发观察字段重复")
		}
		props[k] = v
	}
	return props, nil
}

func mysqlMaintenanceDispatchStopped(id string, props map[string]string) error {
	if !core.ValidID(id) {
		return errors.New("原派发ID无效")
	}
	for _, k := range []string{"LoadState", "ActiveState", "MainPID", "ControlPID", "Job", "Slice", "ControlGroup"} {
		if _, ok := props[k]; !ok {
			return errors.New("原派发缺少完整观察字段")
		}
	}
	// not-found is not shorthand for an unobserved or contradictory process.
	if props["MainPID"] != "0" || props["ControlPID"] != "0" || props["Job"] != "" && props["Job"] != "0" && !strings.HasPrefix(props["Job"], "0 ") {
		return errors.New("原派发仍有执行进程或manager任务")
	}
	if props["LoadState"] == "not-found" {
		if props["ActiveState"] != "inactive" || props["ControlGroup"] != "" || props["Slice"] != "" {
			return errors.New("缺失原派发与其进程属性矛盾")
		}
	} else if props["LoadState"] != "loaded" || props["ActiveState"] != "inactive" && props["ActiveState"] != "failed" {
		return errors.New("原派发尚未明确停止")
	}
	_, e := databaseRestoreDispatchCgroupPaths("panel-mysql-job@"+id+".service", props)
	return e
}

func fenceMySQLMaintenanceDispatch(ctx context.Context, id string) error {
	props, e := mysqlMaintenanceDispatchProperties(ctx, id)
	if e != nil {
		return e
	}
	if e = mysqlMaintenanceDispatchStopped(id, props); e != nil {
		return e
	}
	unit := "panel-mysql-job@" + id + ".service"
	if empty, e := databaseRestoreDispatchCgroupsEmpty(ctx, unit, props); e != nil || !empty {
		return errors.New("原派发控制组仍有进程或不可核对")
	}
	return nil
}

func mysqlMaintenanceStateLockAt(base, name string, mode int) (*os.File, error) {
	return openMySQLStateLockAt(base, name, mode, false)
}

func openMySQLStateLockAt(base, name string, mode int, create bool) (*os.File, error) {
	root, e := openMariaDBCredentialRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	if filepath.Base(name) != name || name == "." || name == ".." {
		return nil, errors.New("固定锁文件名无效")
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if create {
		flags |= unix.O_CREAT
	}
	fd, e := unix.Openat(int(root.Fd()), name, flags, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	info, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e == nil {
		e = syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
	}
	if e != nil {
		f.Close()
		return nil, errors.New("原运行时或实例锁不可取得，未派生新清理尝试")
	}
	return f, nil
}

// The same existing instance lock is shared with ordinary database jobs. These
// nonblocking locks cannot queue behind a running task or archive deletion.
func lockMySQLMaintenanceAuthorityAt(fs mysqlMaintenanceAuthorityFS, server string) (func(), error) {
	if !core.ValidID(server) {
		return nil, errors.New("原实例ID无效")
	}
	runtime, e := mysqlMaintenanceStateLockAt(fs.State, "runtime-lifecycle.lock", syscall.LOCK_SH)
	if e != nil {
		return nil, e
	}
	archive, e := lockMySQLBackupUseAt(fs.State, false)
	if e != nil {
		runtime.Close()
		return nil, e
	}
	instance, e := mysqlMaintenanceStateLockAt(fs.Jobs, server+".lock", syscall.LOCK_EX)
	if e != nil {
		archive.Close()
		runtime.Close()
		return nil, e
	}
	return func() { instance.Close(); archive.Close(); runtime.Close() }, nil
}

func holdMySQLMaintenanceArchives(ctx context.Context, base string, a mysqlMaintenanceAuthority) ([]*os.File, error) {
	backups := []core.DatabaseBackup{a.Operation.Backup}
	if a.Journal != nil && a.Journal.Backup.ID != "" {
		backups = append(backups, a.Journal.Backup)
	}
	files := []*os.File{}
	for _, b := range backups {
		f, actual, e := openVerifiedBackup(ctx, base, b)
		if e == nil && !core.SameDatabaseBackup(actual, b) {
			f.Close()
			e = errors.New("原归档完整清单已变化")
		}
		if e != nil {
			for _, old := range files {
				old.Close()
			}
			return nil, e
		}
		files = append(files, f)
	}
	return files, nil
}

func inspectMySQLMaintenanceCleanupAt(base, id string) (MySQLMaintenanceCleanupStatus, error) {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil {
		return MySQLMaintenanceCleanupStatus{}, e
	}
	s := MySQLMaintenanceCleanupStatus{JobID: id, AdministratorState: r.Phase, Retired: r.Phase == "retired"}
	if r.Retirement == nil {
		return s, nil
	}
	v, e := readMySQLMaintenanceCleanupAt(base, r)
	if errors.Is(e, os.ErrNotExist) {
		return s, nil
	}
	if e != nil {
		return s, e
	}
	a := v.Attempts[len(v.Attempts)-1]
	s.Attempts, s.AttemptID, s.CleanupPhase = len(v.Attempts), a.ID, a.Phase
	return s, nil
}

func InspectMySQLMaintenanceCleanup(ctx context.Context, id string) (MySQLMaintenanceCleanupStatus, error) {
	if os.Geteuid() != 0 {
		return MySQLMaintenanceCleanupStatus{}, errors.New("维护清理入口仅允许root本地使用")
	}
	return inspectMySQLMaintenanceWorkerAt(ctx, mysqlRestoreMaintenanceGuards, id)
}

// A fixed root-only explicit retry. It never enqueues a replacement restore,
// changes a revision, reopens access, or turns an observation into a retry. An
// independent durable worker and normal Core/UI integration are separate gates.
func ResumeMySQLMaintenanceCleanup(ctx context.Context, id string) (MySQLMaintenanceCleanupStatus, error) {
	return StartMySQLMaintenanceCleanup(ctx, id, true)
}

func runManagedMySQLMaintenanceCleanupAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, id, attempt string, lease func(context.Context) error) (MySQLMaintenanceCleanupStatus, error) {
	var empty MySQLMaintenanceCleanupStatus
	if os.Geteuid() != 0 {
		return empty, errors.New("维护清理入口仅允许root本地使用")
	}
	r, e := readMySQLMaintenanceAdminAt(fs.Guards, id)
	if e != nil {
		return empty, e
	}
	if !core.ValidID(attempt) || lease == nil {
		return empty, errors.New("原独立工作身份缺失")
	}
	if e = lease(ctx); e != nil {
		return empty, e
	}
	if r.Phase == "retired" {
		return inspectMySQLMaintenanceCleanupAt(fs.Guards, id)
	}
	if r.Format != 2 || r.Phase != "dropping" || r.Retirement == nil {
		return empty, errors.New("原管理员尚无格式2退役意图，不能用清理入口扩大恢复权限")
	}
	unlock, e := lockMySQLMaintenanceAuthorityAt(fs, r.Operation.Server.ID)
	if e != nil {
		return empty, e
	}
	defer unlock()
	if e = lease(ctx); e != nil {
		return empty, e
	}
	a, e := readMySQLMaintenanceAuthorityAt(fs, r.Operation)
	if e != nil {
		return empty, e
	}
	if a.Decision != r.Retirement.Decision {
		return empty, errors.New("原管理员决定未绑定真实原任务数据回执")
	}
	files, e := holdMySQLMaintenanceArchives(ctx, fs.Backups, a)
	if e != nil {
		return empty, e
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	fence := func(c context.Context) error {
		if e := lease(c); e != nil {
			return e
		}
		current, e := readMySQLMaintenanceAdminAt(fs.Guards, id)
		if e != nil || current.Binding != r.Binding || current.Retirement == nil || *current.Retirement != *r.Retirement {
			return errors.New("原管理员退役身份变化")
		}
		now, e := readMySQLMaintenanceAuthorityAt(fs, r.Operation)
		if e != nil {
			return e
		}
		if now.Binding != a.Binding {
			return errors.New("原任务、数据守卫或数据库修订变化")
		}
		return fenceMySQLMaintenanceDispatch(c, id)
	}
	if e = fence(ctx); e != nil {
		return empty, e
	}
	bootstrap, e := managedMySQLMaintenanceCleanupBootstrap(ctx, r)
	if e != nil {
		return empty, e
	}
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, fs.Guards, id, attempt, a.Decision, bootstrap, fence); e != nil {
		return empty, e
	}
	return inspectMySQLMaintenanceCleanupAt(fs.Guards, id)
}

func managedMySQLMaintenanceCleanupBootstrap(ctx context.Context, r mysqlMaintenanceAdminRecord) (mysqlRestoreQuery, error) {
	release, ok := runtimecatalog.Find(r.Operation.Server.ReleaseID)
	if !ok || release.Family != "mysql" {
		return nil, errors.New("原受管运行时无效")
	}
	if _, e := LoadRuntime(release.ID); e != nil {
		return nil, e
	}
	if r.Target.Endpoint.DataDir != mysqlDir(r.Operation.Server.ID)+"/data/" || r.Target.Endpoint.Socket != mysqlSocket(r.Operation.Server.ID) || r.Target.Endpoint.Port != r.Operation.Server.Port || r.Target.Endpoint.Actor != "root@localhost" || r.Target.Endpoint.Version != runtimecatalog.MySQLReportedVersion(release.Version) {
		return nil, errors.New("原管理员未绑定受管目录、socket、端口或版本")
	}
	for path, want := range map[string]string{release.CLI(): r.Target.ClientSHA, release.Prefix() + "/bin/mysqldump": r.Target.DumpSHA} {
		actual, e := wafNativeFileSHA(ctx, path, 1<<30)
		if e != nil || actual != want {
			return nil, errors.New("原受管客户端程序摘要变化")
		}
	}
	query := mysqlMaintenanceManagedRootQuery(r)
	ep, e := observeMySQLMaintenanceEndpoint(ctx, query)
	if e != nil || ep != r.Target.Endpoint {
		return nil, errors.New("原root登录未对应原管理员完整实例端点")
	}
	return query, nil
}

func mysqlMaintenanceManagedRootQuery(r mysqlMaintenanceAdminRecord) mysqlRestoreQuery {
	release, _ := runtimecatalog.Find(r.Operation.Server.ReleaseID)
	return func(c context.Context, sql string) (string, error) {
		m, e := readMySQL(r.Operation.Server.ID)
		if e != nil || !sameMySQLMaintenanceManagedServer(m, r.Operation.Server) {
			return "", errors.New("原受管实例清单变化")
		}
		f, e := openMySQLMaintenanceBootstrapConfigAt(mysqlConfig(m.Server.ID), r.BootstrapConfigSHA)
		if e != nil {
			return "", e
		}
		defer f.Close()
		actual, e := wafNativeFileSHA(c, release.CLI(), 1<<30)
		if e != nil || actual != r.Target.ClientSHA {
			return "", errors.New("原受管mysql程序摘要变化")
		}
		cmd := exec.CommandContext(c, release.CLI(), "--defaults-file=/proc/self/fd/3", "--protocol=SOCKET", "--socket="+r.Target.Endpoint.Socket, "--batch", "--skip-column-names", "--raw", "--binary-mode", "--default-character-set=utf8mb4", "--local-infile=0", "--skip-reconnect", "--connect-timeout=10")
		cmd.ExtraFiles = []*os.File{f}
		cmd.Env, cmd.Stdin, cmd.WaitDelay = mysqlEnv(release), strings.NewReader(sql), time.Second
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		out, stderr := &boundedBuffer{max: maxMySQLRestoreMaintenance}, &boundedBuffer{max: 2048}
		cmd.Stdout, cmd.Stderr = out, stderr
		if e = cmd.Run(); e != nil {
			for _, line := range strings.Split(stderr.String(), "\n") {
				parts := strings.Fields(line)
				if len(parts) > 1 && parts[0] == "ERROR" {
					return "", fmt.Errorf("原root清理客户端失败 (MySQL %s)", parts[1])
				}
			}
			return "", errors.New("原root清理客户端执行失败")
		}
		if out.truncated {
			return "", errors.New("原root清理查询输出超限")
		}
		return strings.TrimSpace(out.String()), nil
	}
}

func openMySQLMaintenanceBootstrapConfigAt(base, want string) (*os.File, error) {
	if !validMySQLPrivilegeSHA(want) {
		return nil, errors.New("原root配置摘要无效")
	}
	f, e := openMySQLMaintenancePrivateFileAt(base, "root.cnf")
	if e != nil {
		return nil, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e == nil && (len(raw) > 4096 || core.Hash(string(raw)) != want) {
		e = errors.New("原root配置已变化，未使用替代凭据")
	}
	if e == nil {
		_, e = f.Seek(0, 0)
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
