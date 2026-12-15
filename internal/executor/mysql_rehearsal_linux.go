//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// This is a private restore component, not an additional SQL/command API. The
// database job must still implement the guarded cutover before using its result.
const mysqlRehearsals = "/var/lib/panel-executor/mysql-rehearsals"

type mysqlRehearsalRequest struct {
	JobID      string                            `json:"job_id"`
	AttemptID  string                            `json:"attempt_id"`
	Server     core.DatabaseServer               `json:"server"`
	Database   core.Database                     `json:"database"`
	Backup     core.DatabaseBackup               `json:"backup"`
	Legacy     *mysqlRehearsalLegacyConditions   `json:"legacy_conditions,omitempty"`
	Privileges *mysqlRehearsalPrivilegeReference `json:"privileges,omitempty"`
	// A closed private-source profile, included in the original request binding.
	// No HTTP field or arbitrary mysqld argument can select this capability.
	LocalBinaryLog bool `json:"local_binary_log,omitempty"`
}

type mysqlRehearsalRecord struct {
	Format                    int                          `json:"format"`
	RunIsolationFormat        int                          `json:"run_isolation_format,omitempty"`
	Request                   mysqlRehearsalRequest        `json:"request"`
	Binding                   string                       `json:"binding"`
	BinarySHA256              string                       `json:"binary_sha256"`
	CredentialSHA256          string                       `json:"credential_sha256"`
	Phase                     string                       `json:"phase"`
	CreatedAt                 string                       `json:"created_at"`
	UpdatedAt                 string                       `json:"updated_at"`
	InvocationID              string                       `json:"invocation_id,omitempty"`
	PID                       int                          `json:"pid,omitempty"`
	StartTime                 uint64                       `json:"start_time,omitempty"`
	UID                       uint32                       `json:"uid,omitempty"`
	Validation                *mysqlRehearsalValidation    `json:"validation,omitempty"`
	StateIdentity             *mysqlRehearsalStateIdentity `json:"state_identity,omitempty"`
	DefinerCopies             []core.DatabaseBackupDefiner `json:"definer_copies,omitempty"`
	AdministratorPhase        string                       `json:"administrator_phase,omitempty"`
	AdministratorIntentSHA256 string                       `json:"administrator_intent_sha256,omitempty"`
	cleanupPhase              string
	workerPending             bool
	workerUnits               []string
}

type mysqlRehearsalPlan struct {
	Name, Unit, Socket, State, Binary, Description string
	Initialize, Run                                []string
	Properties                                     []string
	Administrator                                  string
}

func mysqlRehearsalContract(in mysqlRehearsalRequest) error {
	r, ok := runtimecatalog.Find(in.Server.ReleaseID)
	b := in.Backup
	if !core.ValidID(in.JobID) || !core.ValidID(in.AttemptID) || !core.ValidDatabaseServer(in.Server) || !ok || r.Family != "mysql" ||
		!core.ValidID(in.Database.ID) || !core.ValidDatabaseName(in.Database.Name) || in.Database.ServerID != in.Server.ID ||
		!core.ValidID(b.ID) || b.ServerID != in.Server.ID || b.DatabaseID != in.Database.ID || b.Version != r.Version ||
		b.Bytes < 1 || b.Bytes > 4<<30 || len(b.SHA256) != 64 || b.Provenance != nil && b.Provenance.DatabaseName != in.Database.Name {
		return errors.New("隔离演练缺少完整的任务、尝试、实例、数据库或来源绑定")
	}
	if e := core.ValidateDatabaseBackupProvenance(b); e != nil {
		return e
	}
	if e := validateMySQLRehearsalLegacy(in); e != nil {
		return e
	}
	if in.Privileges != nil && !validMySQLRehearsalPrivilegeReference(in.Privileges) {
		return errors.New("原演练权限上下文引用无效")
	}
	raw, _ := json.Marshal(in)
	if len(raw) > 20<<10 {
		return errors.New("演练请求元数据超过20KiB")
	}
	return nil
}

func mysqlRehearsalLock(dir string) (*os.File, error) {
	root, err := importRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fd, err := openRootPathNoLinks(root, "attempt.lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := fd.Stat()
	if err != nil || privateBackupEntry(info, false) != nil {
		fd.Close()
		return nil, errors.New("隔离演练锁归属异常")
	}
	if err = syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		fd.Close()
		return nil, errors.New("原隔离演练正在核对，请读取原尝试")
	}
	return fd, nil
}

func mysqlRehearsalBinding(in mysqlRehearsalRequest) string {
	b, _ := json.Marshal(in)
	return core.Hash(string(b))
}

func planMySQLRehearsal(in mysqlRehearsalRequest) (mysqlRehearsalPlan, error) {
	var p mysqlRehearsalPlan
	if err := mysqlRehearsalContract(in); err != nil {
		return p, err
	}
	r, _ := runtimecatalog.Find(in.Server.ReleaseID)
	p.Name = "panel-mysql-rehearsal-" + in.AttemptID
	p.Unit, p.Socket, p.State = p.Name+".service", "/run/"+p.Name+"/mysql.sock", "/var/lib/"+p.Name
	p.Binary, p.Description = r.Prefix()+"/bin/mysqld", "panel mysql rehearsal "+mysqlRehearsalBinding(in)
	if in.Privileges != nil {
		p.Administrator = in.Privileges.Administrator
	}
	p.Initialize = []string{"--no-defaults", "--initialize-insecure", "--basedir=" + r.Prefix(), "--datadir=" + p.State + "/data", "--innodb-buffer-pool-size=64M", "--performance-schema=OFF"}
	p.Run = []string{"--no-defaults", "--basedir=" + r.Prefix(), "--datadir=" + p.State + "/data", "--socket=" + p.Socket,
		"--pid-file=" + p.State + "/mysql.pid", "--log-error=" + p.State + "/mysql.log", "--tmpdir=" + p.State,
		"--skip-networking", "--mysqlx=OFF", "--skip-log-bin", "--performance-schema=OFF", "--event-scheduler=OFF", "--secure-file-priv=NULL", "--local-infile=OFF",
		"--innodb-buffer-pool-size=64M", "--innodb-redo-log-capacity=64M", "--max-connections=8", "--table-open-cache=64"}
	if in.LocalBinaryLog {
		for i, arg := range p.Run {
			if arg == "--skip-log-bin" {
				p.Run[i] = "--log-bin=" + p.State + "/data/panel-binlog"
			}
		}
	}
	p.Properties = []string{"Type=exec", "DynamicUser=yes", "PrivateTmp=yes", "PrivateNetwork=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes", "NoNewPrivileges=yes", "RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "LockPersonality=yes",
		"CapabilityBoundingSet=", "AmbientCapabilities=", "RestrictAddressFamilies=AF_UNIX", "UMask=0077", "Restart=no", "KillMode=control-group",
		"MemoryHigh=320M", "MemoryMax=384M", "MemorySwapMax=0", "CPUQuota=100%", "TasksMax=64", "IOWeight=10", "RuntimeMaxSec=1800", "TimeoutStartSec=180", "TimeoutStopSec=30",
		"RuntimeDirectory=" + p.Name, "RuntimeDirectoryMode=0700", "StateDirectory=" + p.Name, "StateDirectoryMode=0700",
		"TemporaryFileSystem=/run:ro,nosuid,nodev,noexec,size=1M",
		"InaccessiblePaths=/etc/panel /srv/panel /var/lib/panel /var/lib/panel-executor /var/backups/panel",
		"ExecStartPre=" + p.Binary + " " + strings.Join(p.Initialize, " ")}
	return p, nil
}

// These paths cannot come from an HTTP request. The At seam allows an explicitly
// owned Linux QA directory without making another managed production instance.
func mysqlRehearsalDirectory(base, attempt string) (string, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || !core.ValidID(attempt) {
		return "", errors.New("隔离演练私有记录目录无效")
	}
	root, err := mysqlRehearsalRoot(base)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err = root.Mkdir(attempt, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	dir := filepath.Join(base, attempt)
	child, err := importRoot(dir)
	if err == nil {
		child.Close()
	}
	return dir, err
}

func readMySQLRehearsal(dir string, in mysqlRehearsalRequest) (mysqlRehearsalRecord, error) {
	rec, err := readMySQLRehearsalRecord(dir)
	if err == nil && rec.Binding != mysqlRehearsalBinding(in) {
		err = errors.New("隔离演练原尝试被换用")
	}
	return rec, err
}

func readMySQLRehearsalRecord(dir string) (mysqlRehearsalRecord, error) {
	var rec mysqlRehearsalRecord
	root, err := importRoot(dir)
	if err != nil {
		return rec, err
	}
	defer root.Close()
	f, err := openImportFile(root, "record.json")
	if err != nil {
		return rec, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil || len(b) > 32768 || decodeNginxGuardObject(b, &rec) != nil || rec.Format != 1 && rec.Format != 2 || rec.RunIsolationFormat < 0 || rec.RunIsolationFormat > 1 ||
		mysqlRehearsalContract(rec.Request) != nil || rec.Binding != mysqlRehearsalBinding(rec.Request) || len(rec.BinarySHA256) != 64 || len(rec.CredentialSHA256) != 64 {
		return rec, errors.New("隔离演练记录损坏或原尝试被换用")
	}
	if rec.Format == 1 && (rec.Request.Privileges != nil || rec.AdministratorPhase != "" || rec.AdministratorIntentSHA256 != "") || rec.Format == 2 && (rec.Request.Privileges == nil || rec.AdministratorPhase != "prepared" && rec.AdministratorPhase != "creating" && rec.AdministratorPhase != "ready" || rec.AdministratorPhase == "prepared" && rec.AdministratorIntentSHA256 != "" || rec.AdministratorPhase != "prepared" && !validMySQLPrivilegeSHA(rec.AdministratorIntentSHA256)) {
		return rec, errors.New("原私有管理员创建阶段或意图无效")
	}
	if rec.Format == 2 && rec.Phase != "starting" && rec.Phase != "stopped" && rec.AdministratorPhase != "ready" {
		return rec, errors.New("管理员未核验的演练不能进入可用阶段")
	}
	switch rec.Phase {
	case "starting", "ready", "importing", "validated", "stopped":
	default:
		return rec, errors.New("隔离演练阶段无效")
	}
	return rec, nil
}

func admitMySQLRehearsal(p mysqlRehearsalPlan, size int64) error {
	controllers, err := readModuleProcFile("/sys/fs/cgroup/cgroup.controllers", 65536)
	if err != nil {
		return errors.New("无法核对隔离演练资源控制器，未启动新实例")
	}
	for _, controller := range []string{"memory", "cpu", "pids"} {
		if !strings.Contains(" "+strings.Join(strings.Fields(string(controllers)), " ")+" ", " "+controller+" ") {
			return errors.New("缺少隔离演练所需的资源控制器")
		}
	}
	b, err := readModuleProcFile("/proc/meminfo", 65536)
	if err != nil {
		return err
	}
	available := int64(-1)
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "MemAvailable:" && f[2] == "kB" {
			v, e := strconv.ParseInt(f[1], 10, 64)
			if e == nil && v >= 0 && v < 1<<50 {
				available = v * 1024
			}
		}
	}
	if available < 640<<20 {
		return errors.New("隔离演练要求至少 640 MiB 可用内存；未修改原数据库")
	}
	var disk syscall.Statfs_t
	if err = syscall.Statfs("/var/lib", &disk); err != nil {
		return err
	}
	needed := max(uint64(size)*8, uint64(512<<20))
	if uint64(disk.Bavail)*uint64(disk.Bsize) < needed {
		return errors.New("隔离演练独立数据目录空间不足；未修改原数据库")
	}
	for _, path := range []string{p.State, "/var/lib/private/" + p.Name, filepath.Dir(p.Socket)} {
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("隔离演练目录已存在或不可验证，拒绝接管")
		}
	}
	return nil
}

func mysqlRehearsalProperties(ctx context.Context, p mysqlRehearsalPlan) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "--property=LoadState,ActiveState,SubState,MainPID,ControlPID,InvocationID,Description,Transient,DynamicUser,PrivateNetwork,PrivateDevices,ProtectSystem,NoNewPrivileges,MemoryMax,MemorySwapMax,RuntimeMaxUSec,ExecStart,ExecStartPre,DropInPaths,Result,ExecMainCode,ExecMainStatus")
	out := &boundedBuffer{max: 32768}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, io.Discard, time.Second
	if err := cmd.Run(); err != nil || out.truncated {
		return nil, errors.New("无法只读核对原隔离演练单元")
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
	for k, want := range map[string]string{"Description": p.Description, "Transient": "yes", "DynamicUser": "yes", "PrivateNetwork": "yes", "PrivateDevices": "yes", "ProtectSystem": "strict", "NoNewPrivileges": "yes", "MemoryMax": "402653184", "MemorySwapMax": "0", "RuntimeMaxUSec": "30min", "DropInPaths": ""} {
		if props[k] != want {
			return nil, fmt.Errorf("原隔离演练单元属性 %s 变化，拒绝接管", k)
		}
	}
	for k, argv := range map[string][]string{"ExecStart": p.Run, "ExecStartPre": p.Initialize} {
		want := "path=" + p.Binary + " ; argv[]=" + p.Binary + " " + strings.Join(argv, " ") + " ;"
		if strings.Count(props[k], "argv[]=") != 1 || !strings.Contains(props[k], want) {
			return nil, errors.New("原隔离演练单元程序或固定参数变化")
		}
	}
	return props, nil
}

func observeMySQLRehearsal(ctx context.Context, p mysqlRehearsalPlan, rec mysqlRehearsalRecord) (mysqlRehearsalRecord, error) {
	props, err := mysqlRehearsalProperties(ctx, p)
	if err != nil {
		return rec, err
	}
	pid, _ := strconv.Atoi(props["MainPID"])
	if props["LoadState"] == "not-found" || pid <= 1 || props["ActiveState"] != "active" {
		return rec, errors.New("原隔离演练未运行；仅观察，不重建或重提原尝试")
	}
	invocation := props["InvocationID"]
	if !core.ValidID(invocation) || rec.InvocationID != "" && rec.InvocationID != invocation {
		return rec, errors.New("原隔离演练运行代次发生变化")
	}
	start, err := moduleProcessStart("/proc", pid)
	if err != nil || rec.PID != 0 && (rec.PID != pid || rec.StartTime != start) {
		return rec, errors.New("原隔离演练进程已变化")
	}
	binary, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || binary != p.Binary {
		return rec, errors.New("隔离演练实际程序身份不匹配")
	}
	args, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || string(args) != strings.Join(append([]string{p.Binary}, p.Run...), "\x00")+"\x00" {
		return rec, errors.New("隔离演练实际命令与记录不匹配")
	}
	status, err := readModuleProcFile(fmt.Sprintf("/proc/%d/status", pid), 32768)
	if err != nil {
		return rec, err
	}
	uid := uint64(0)
	for _, line := range strings.Split(string(status), "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[0] == "Uid:" && f[1] == f[2] && f[2] == f[3] && f[3] == f[4] {
			uid, _ = strconv.ParseUint(f[1], 10, 32)
		}
	}
	if uid == 0 || !strings.Contains(string(status), "CapEff:\t0000000000000000\n") || !strings.Contains(string(status), "NoNewPrivs:\t1\n") {
		return rec, errors.New("隔离演练未使用无特权身份")
	}
	group, err := readModuleProcFile(fmt.Sprintf("/proc/%d/cgroup", pid), 8192)
	if err != nil || strings.TrimSpace(string(group)) != "0::/system.slice/"+p.Unit {
		return rec, errors.New("隔离演练实际进程不在原固定控制组")
	}
	if _, err = mysqlRehearsalCgroupBudget(ctx, p); err != nil {
		return rec, err
	}
	identity, err := captureMySQLRehearsalState(mysqlRehearsalNativeFS(), p, uint32(uid))
	if err != nil {
		return rec, err
	}
	if rec.StateIdentity != nil && *rec.StateIdentity != identity {
		return rec, errors.New("隔离演练原状态目录或入口身份变化")
	}
	rec.StateIdentity = &identity
	for _, ns := range []string{"net", "mnt"} {
		own, e := os.Readlink("/proc/self/ns/" + ns)
		other, f := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
		if e != nil || f != nil || own == other {
			return rec, errors.New("隔离演练未隔离网络或挂载空间")
		}
	}
	if rec.RunIsolationFormat == 1 {
		if err = verifyMySQLRehearsalRunNamespace(pid, p); err != nil {
			return rec, err
		}
	}
	sha, err := wafNativeFileSHA(ctx, p.Binary, 1<<30)
	if err != nil || sha != rec.BinarySHA256 {
		return rec, errors.New("隔离演练实际程序摘要变化")
	}
	rec.PID, rec.StartTime, rec.UID, rec.InvocationID = pid, start, uint32(uid), invocation
	return rec, nil
}

func mysqlRehearsalQuery(ctx context.Context, dir string, p mysqlRehearsalPlan, authenticated bool, sql string) (string, error) {
	out := &boundedBuffer{max: 65536}
	err := mysqlRehearsalCommand(ctx, dir, p, "mysql", authenticated, []string{"--batch", "--skip-column-names", "--raw", "--binary-mode", "--local-infile=0", "--connect-timeout=2"}, strings.NewReader(sql), out)
	if err != nil {
		return "", err
	}
	if out.truncated {
		return "", errors.New("隔离演练 SQL 核对输出超限")
	}
	return strings.TrimSpace(out.String()), nil
}

func mysqlRehearsalCommand(ctx context.Context, dir string, p mysqlRehearsalPlan, program string, authenticated bool, args []string, input io.Reader, output io.Writer) error {
	if program != "mysql" && program != "mysqldump" {
		return errors.New("隔离演练客户端无效")
	}
	raw := []string{"--no-defaults", "--protocol=SOCKET", "--socket=" + p.Socket, "--user=root"}
	if authenticated {
		if _, err := readMySQLRehearsalPassword(dir, p); err != nil {
			return err
		}
		raw = []string{"--defaults-file=" + filepath.Join(dir, "root.cnf")}
	}
	// Bind SQL identifiers/JSON/data to UTF-8 instead of the client's compiled
	// default (latin1 in some builds). Archive SET NAMES still governs its SQL.
	raw = append(raw, "--default-character-set=utf8mb4")
	args = append(raw, args...)
	r, _ := runtimecatalog.Find("mysql-" + filepath.Base(filepath.Dir(filepath.Dir(p.Binary))))
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(p.Binary), program), args...)
	cmd.Env, cmd.Stdin, cmd.WaitDelay = mysqlEnv(r), input, time.Second
	stderr := &boundedBuffer{max: 2048}
	cmd.Stdout, cmd.Stderr = output, stderr
	if err := cmd.Run(); err != nil {
		detail := ""
		for _, line := range strings.Split(stderr.String(), "\n") {
			f := strings.Fields(line)
			if len(f) > 1 && f[0] == "ERROR" {
				if _, e := strconv.Atoi(f[1]); e == nil {
					detail = " (MySQL " + f[1] + ")"
				}
				break
			}
		}
		return fmt.Errorf("隔离演练私有 SQL 核对失败%s", detail)
	}
	return nil
}

func readMySQLRehearsalPassword(dir string, p mysqlRehearsalPlan) (string, error) {
	root, err := importRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := openImportFile(root, "root.cnf")
	if err != nil {
		return "", err
	}
	defer f.Close()
	cnf, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(cnf) > 1024 {
		return "", errors.New("演练私有凭据无法核对")
	}
	prefix, suffix := "[client]\nprotocol=SOCKET\nuser="+mysqlRehearsalClientUser(p)+"\npassword=", "\nsocket="+p.Socket+"\n"
	if !strings.HasPrefix(string(cnf), prefix) || !strings.HasSuffix(string(cnf), suffix) {
		return "", errors.New("演练私有凭据参数变化")
	}
	password := strings.TrimSuffix(strings.TrimPrefix(string(cnf), prefix), suffix)
	if len(password) != 64 || !core.ValidID(password[:32]) || !core.ValidID(password[32:]) {
		return "", errors.New("演练私有凭据格式变化")
	}
	return password, nil
}

func prepareMySQLRehearsalAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest) (mysqlRehearsalRecord, error) {
	return prepareMySQLRehearsalCheckpointAt(ctx, base, backups, in, nil)
}

// The private test checkpoint cannot be supplied by any API, task or CLI.
// Native callers always pass nil; it permits a real death before observation.
func prepareMySQLRehearsalCheckpointAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest, checkpoint func() error) (mysqlRehearsalRecord, error) {
	return prepareMySQLRehearsalModeAt(ctx, base, backups, in, nil, checkpoint, nil)
}

// Bootstrap seam is private to package QA; no task/API/CLI can inject SQL or a
// callback. Native callers pass nil and use only the fixed bootstrap query.
func prepareMySQLRehearsalModeAt(ctx context.Context, base, backups string, in mysqlRehearsalRequest, execution *mysqlRehearsalPrivilegeContext, checkpoint func() error, bootstrapHook mysqlAuthorizationQuery) (mysqlRehearsalRecord, error) {
	var rec mysqlRehearsalRecord
	if in.Privileges != nil {
		if execution == nil || verifyMySQLRehearsalPrivilegeReference(in, *execution) != nil {
			return rec, errors.New("新演练须读取原完整权限上下文，不能退回旧宽授权入口")
		}
	} else if execution != nil {
		return rec, errors.New("旧演练不能追加新的完整权限上下文")
	}
	p, err := planMySQLRehearsal(in)
	if err != nil {
		return rec, err
	}
	lock, err := runtimeUseLock()
	if err != nil {
		return rec, err
	}
	defer lock.Close()
	if _, err = LoadRuntime(in.Server.ReleaseID); err != nil {
		return rec, err
	}
	f, actual, err := openVerifiedBackup(ctx, backups, in.Backup)
	if err != nil {
		return rec, err
	}
	f.Close()
	if !core.SameDatabaseBackup(actual, in.Backup) {
		return rec, errors.New("隔离演练备份来源变化")
	}
	admission, err := waitMySQLRehearsalAdmission(ctx, base)
	if err != nil {
		return rec, err
	}
	defer admission.Close()
	dir, err := mysqlRehearsalDirectory(base, in.AttemptID)
	if err != nil {
		return rec, err
	}
	// A process-independent lock also serializes two clients observing/resuming
	// the same attempt. A caller never supplies another unit or state path.
	fd, err := mysqlRehearsalLock(dir)
	if err != nil {
		return rec, err
	}
	defer fd.Close()
	old, readErr := readMySQLRehearsal(dir, in)
	if readErr == nil {
		rec = old
		if in.Privileges != nil {
			original, e := readMySQLRehearsalPrivilegeContext(dir, in)
			if e != nil || !sameMySQLRehearsalPrivilegeContext(original, *execution) {
				return rec, errors.New("原演练完整上下文缺失或变化，未替换")
			}
		}
		if rec.Phase == "stopped" {
			return rec, errors.New("原隔离演练已停止；不得重新初始化同一尝试")
		}
		if rec.Phase == "importing" {
			return rec, errors.New("原演练导入结果尚未确认；保留原实例，不自动清库或重放")
		}
	} else if errors.Is(readErr, os.ErrNotExist) {
		// An orphan credential or partial directory is not a fresh attempt.
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 1 || entries[0].Name() != "attempt.lock" {
			return rec, errors.New("隔离演练存在未归属的旧文件，拒绝覆盖")
		}
		if e = admitMySQLRehearsalSlot(ctx, base, in.AttemptID); e != nil {
			return rec, e
		}
		props, e := mysqlRehearsalProperties(ctx, p)
		if e != nil || props["LoadState"] != "not-found" {
			return rec, errors.New("隔离演练单元已存在或不可验证，拒绝接管")
		}
		archiveSize := in.Backup.Bytes
		if execution != nil && execution.Environment != nil {
			archiveSize += execution.Environment.Bytes
		}
		if err = admitMySQLRehearsal(p, archiveSize); err != nil {
			return rec, err
		}
		sha, e := wafNativeFileSHA(ctx, p.Binary, 1<<30)
		if e != nil {
			return rec, e
		}
		password := core.ID() + core.ID()
		cnf := "[client]\nprotocol=SOCKET\nuser=" + mysqlRehearsalClientUser(p) + "\npassword=" + password + "\nsocket=" + p.Socket + "\n"
		if err = atomicWrite(filepath.Join(dir, "root.cnf"), []byte(cnf), 0600); err != nil {
			return rec, err
		}
		rec = mysqlRehearsalRecord{Format: 1, RunIsolationFormat: 1, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: sha, CredentialSHA256: core.Hash(password), Phase: "starting", CreatedAt: core.Now(), UpdatedAt: core.Now()}
		if in.Privileges != nil {
			rec.Format, rec.AdministratorPhase = 2, "prepared"
		}
		if err = writeJSON(filepath.Join(dir, "record.json"), rec); err != nil {
			return rec, err
		}
		if execution != nil {
			raw, e := json.Marshal(execution)
			if e != nil || len(raw)+1 > 8<<20 {
				return rec, errors.New("原完整权限文件超限")
			}
			if err = atomicWrite(filepath.Join(dir, "privileges.json"), append(raw, '\n'), 0600); err != nil {
				return rec, err
			}
		}
		args := []string{"--quiet", "--no-ask-password", "--unit=" + p.Unit, "--description=" + p.Description}
		for _, prop := range p.Properties {
			args = append(args, "--property="+prop)
		}
		r, _ := runtimecatalog.Find(in.Server.ReleaseID)
		for _, env := range mysqlEnv(r) {
			args = append(args, "--setenv="+env)
		}
		args = append(args, p.Binary)
		args = append(args, p.Run...)
		cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
		cmd.Env, cmd.Stdout, cmd.Stderr, cmd.WaitDelay = []string{"PATH=/usr/bin:/bin", "LANG=C"}, io.Discard, io.Discard, time.Second
		// The intent was synced first. A lost reply is resolved only by observing
		// this unit; never by submitting a second systemd-run or initializing again.
		_ = cmd.Run()
		if checkpoint != nil {
			if err = checkpoint(); err != nil {
				return rec, err
			}
		}
	} else {
		return rec, readErr
	}
	password, err := readMySQLRehearsalPassword(dir, p)
	if err != nil || core.Hash(password) != rec.CredentialSHA256 {
		return rec, errors.New("原隔离演练私有凭据变化")
	}
	deadline := time.Now().Add(150 * time.Second)
	for {
		if err = ctx.Err(); err != nil {
			return rec, err
		}
		unboundState := rec.StateIdentity == nil
		rec, err = observeMySQLRehearsal(ctx, p, rec)
		if err != nil {
			return rec, err
		}
		if unboundState {
			if err = writeJSON(filepath.Join(dir, "record.json"), rec); err != nil {
				return rec, err
			}
		}
		query := "SELECT @@version,@@datadir,@@socket,@@skip_networking,@@event_scheduler;\n"
		got, e := mysqlRehearsalQuery(ctx, dir, p, true, query)
		if in.Privileges != nil {
			if rec.AdministratorPhase != "ready" {
				// Wait for the new server with read-only bootstrap queries before
				// saving the once-only CREATE decision. Socket absence is not a write.
				auth := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
				rawQuery := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, false, sql) }
				if rec.AdministratorPhase == "creating" || e == nil {
					if err = ensureMySQLRehearsalAdministrator(dir, in, *execution, password, &rec, rawQuery, auth); err != nil {
						return rec, err
					}
				} else if actual, rawErr := rawQuery(query); rawErr == nil {
					if actual != runtimecatalog.MySQLReportedVersion(in.Backup.Version)+"\t"+p.State+"/data/\t"+p.Socket+"\t1\tOFF" {
						return rec, errors.New("bootstrap实例身份未知，未创建管理员")
					}
					bootstrap := rawQuery
					if bootstrapHook != nil {
						bootstrap = bootstrapHook
					}
					if err = ensureMySQLRehearsalAdministrator(dir, in, *execution, password, &rec, bootstrap, auth); err != nil {
						return rec, err
					}
				}
			}
			if rec.AdministratorPhase == "ready" {
				if err = verifyMySQLRehearsalAdministrator(in, *execution, func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }); err != nil {
					return rec, err
				}
				got, e = mysqlRehearsalQuery(ctx, dir, p, true, query)
			}
		} else if e != nil && rec.Phase == "starting" {
			_, _ = mysqlRehearsalQuery(ctx, dir, p, false, "ALTER USER 'root'@'localhost' IDENTIFIED BY '"+password+"';\n")
			got, e = mysqlRehearsalQuery(ctx, dir, p, true, query)
		}
		if e == nil {
			want := runtimecatalog.MySQLReportedVersion(in.Backup.Version) + "\t" + p.State + "/data/\t" + p.Socket + "\t1\tOFF"
			if got != want {
				return rec, errors.New("演练实际版本、独立目录、Socket、网络或事件状态不符")
			}
			if rec.Format == 2 && rec.Phase == "validated" {
				return rec, nil
			}
			if rec.Phase != "validated" {
				rec.Phase = "ready"
			}
			rec.UpdatedAt = core.Now()
			return rec, writeJSON(filepath.Join(dir, "record.json"), rec)
		}
		if time.Now().After(deadline) {
			return rec, errors.New("原演练实例尚未就绪；保留原尝试，不重建")
		}
		select {
		case <-ctx.Done():
			return rec, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func stopMySQLRehearsalAt(ctx context.Context, base string, in mysqlRehearsalRequest) error {
	p, err := planMySQLRehearsal(in)
	if err != nil {
		return err
	}
	runtimeLock, err := runtimeUseLock()
	if err != nil {
		return err
	}
	defer runtimeLock.Close()
	admission, err := waitMySQLRehearsalAdmission(ctx, base)
	if err != nil {
		return err
	}
	defer admission.Close()
	dir := filepath.Join(base, in.AttemptID)
	fd, err := mysqlRehearsalLock(dir)
	if err != nil {
		return err
	}
	defer fd.Close()
	rec, err := readMySQLRehearsal(dir, in)
	if err != nil {
		return err
	}
	props, err := mysqlRehearsalProperties(ctx, p)
	if err != nil {
		return err
	}
	if props["LoadState"] != "not-found" && (props["MainPID"] != "0" || props["ControlPID"] != "0") {
		if rec.InvocationID != "" && rec.InvocationID != props["InvocationID"] {
			return errors.New("演练代次变化，拒绝停止其他进程")
		}
		if props["MainPID"] != "0" {
			observed, e := observeMySQLRehearsal(ctx, p, rec)
			if e != nil {
				return e
			}
			// The first owner may die after systemd starts mysqld but before
			// publishing its observed directory identity. Bind that still-live,
			// fully attested invocation before stopping it; never infer ownership
			// afterwards from a stopped directory's name or dynamic UID.
			if !sameJournalValue(rec, observed) {
				if err = writeJSON(filepath.Join(dir, "record.json"), observed); err != nil {
					return err
				}
				rec = observed
			}
			if rec.StateIdentity == nil {
				return errors.New("原隔离演练目录身份尚未持久绑定，未停止")
			}
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "stop", p.Unit)
		cmd.Stdout, cmd.Stderr, cmd.WaitDelay = io.Discard, io.Discard, time.Second
		if err = cmd.Run(); err != nil {
			return errors.New("原演练停止结果未知；保留目录并继续核对原单元")
		}
	}
	props, err = mysqlRehearsalProperties(ctx, p)
	if err != nil || props["LoadState"] != "not-found" && (props["MainPID"] != "0" || props["ControlPID"] != "0") {
		return errors.New("原演练仍有进程，未删除数据目录")
	}
	if empty, e := mysqlRehearsalCgroupEmpty(ctx, p); e != nil || !empty {
		return errors.New("原演练控制组仍有进程或不可核对，保留原意图")
	}
	if rec.Phase == "stopped" {
		return nil
	}
	rec.Phase, rec.UpdatedAt = "stopped", core.Now()
	return writeJSON(filepath.Join(dir, "record.json"), rec)
}
