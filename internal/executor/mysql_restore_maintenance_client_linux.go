//go:build linux

package executor

import (
	"context"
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

func mysqlMaintenanceClientArgs(program string, args []string) bool {
	if program != "mysql" && program != "mysqldump" || len(args) > 128 {
		return false
	}
	common := map[string]bool{"--version": true, "--default-character-set=utf8mb4": true}
	mysql := map[string]bool{"--batch": true, "--skip-column-names": true, "--raw": true, "--binary-mode": true, "--unbuffered": true, "--skip-reconnect": true, "--connect-timeout=10": true, "--local-infile=0": true}
	dump := map[string]bool{"--single-transaction": true, "--skip-lock-tables": true, "--routines": true, "--triggers": true, "--events": true, "--hex-blob": true, "--set-gtid-purged=OFF": true, "--no-tablespaces": true, "--column-statistics=0": true, "--databases": true, "--compact": true, "--no-create-info": true, "--skip-triggers": true, "--skip-extended-insert": true, "--skip-add-locks": true, "--skip-comments": true, "--no-data": true}
	names, afterEnd := 0, false
	for _, arg := range args {
		if program == "mysqldump" && arg == "--" && !afterEnd {
			afterEnd = true
			continue
		}
		if !afterEnd && (common[arg] || program == "mysql" && mysql[arg] || program == "mysqldump" && dump[arg]) {
			continue
		}
		if program != "mysqldump" || !validMySQLEnvironmentSchemaName(arg) || mysqlEnvironmentSystemSchema(arg) || !afterEnd && (!core.ValidDatabaseName(arg) || strings.HasPrefix(arg, "-")) {
			return false
		}
		names++
		if names > 32 {
			return false
		}
	}
	return true
}

// Only this fixed two-tool client can consume the sealed anonymous descriptor.
// No caller-supplied credential/host/socket/config/plugin/output options, shell,
// disk client file, MYSQL_PWD or password in argv are accepted.
func mysqlMaintenanceAdminCommandAt(ctx context.Context, base, id, program string, args []string, input io.Reader, output io.Writer) error {
	if !mysqlMaintenanceClientArgs(program, args) {
		return errors.New("维护客户端仅接受固定程序和受控备份/核对参数")
	}
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil {
		return e
	}
	if r.Phase != "creating" && r.Phase != "ready" {
		return errors.New("原管理员凭据未就绪或已退役，未启动客户端")
	}
	release, ok := runtimecatalog.Find(r.Operation.Server.ReleaseID)
	if !ok || release.Family != "mysql" || runtimecatalog.MySQLReportedVersion(release.Version) != r.Target.Endpoint.Version {
		return errors.New("维护客户端精确版本不符")
	}
	path, want := release.CLI(), r.Target.ClientSHA
	if program == "mysqldump" {
		path, want = release.Prefix()+"/bin/mysqldump", r.Target.DumpSHA
	}
	sha, e := wafNativeFileSHA(ctx, path, 1<<30)
	if e != nil || sha != want {
		return errors.New("维护客户端实际程序摘要已变化，未执行SQL")
	}
	fd, e := unix.MemfdCreate("panel-maintenance-client", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "panel-maintenance-client")
	defer f.Close()
	config := fmt.Sprintf("[client]\nprotocol=SOCKET\nuser=%s\npassword=%s\nsocket=%s\n", r.Administrator.User, r.Secret, r.Target.Endpoint.Socket)
	if _, e = f.WriteString(config); e != nil {
		return e
	}
	if e = f.Chmod(0400); e != nil {
		return e
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK); e != nil {
		return e
	}
	argv := []string{"--defaults-file=/proc/self/fd/3", "--default-character-set=utf8mb4"}
	if program == "mysql" {
		argv = append(argv, "--binary-mode", "--local-infile=0", "--skip-reconnect", "--connect-timeout=10")
	}
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, path, argv...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Dir, cmd.WaitDelay = mysqlEnv(release), input, output, "/", 2*time.Second
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	stderr := &boundedBuffer{max: 2048}
	cmd.Stderr = stderr
	if e = cmd.Run(); e != nil {
		code := ""
		for _, line := range strings.Split(stderr.String(), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 1 && fields[0] == "ERROR" {
				code = " (MySQL " + fields[1] + ")"
				break
			}
		}
		return fmt.Errorf("原维护客户端执行失败%s", code)
	}
	return nil
}

func mysqlMaintenanceAdminQueryAt(ctx context.Context, base, id, sql string) (string, error) {
	out := &boundedBuffer{max: maxMySQLRestoreMaintenance}
	e := mysqlMaintenanceAdminCommandAt(ctx, base, id, "mysql", []string{"--batch", "--skip-column-names", "--raw", "--binary-mode"}, strings.NewReader(sql), out)
	if e != nil {
		return "", e
	}
	if out.truncated {
		return "", errors.New("原维护客户端完整查询输出超限")
	}
	return strings.TrimSpace(out.String()), nil
}

func mysqlMaintenanceAdminClientAt(ctx context.Context, base, id string) (mysqlBackupClient, error) {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil || r.Phase != "ready" {
		return mysqlBackupClient{}, errors.New("原维护管理员尚未完整就绪")
	}
	binding := r.Binding
	verify := func() error {
		current, e := readMySQLMaintenanceAdminAt(base, id)
		if e != nil || current.Binding != binding || current.Phase != "ready" {
			return errors.New("原维护客户端绑定或阶段已变化")
		}
		raw := func(c context.Context, sql string) (string, error) {
			return mysqlMaintenanceAdminQueryAt(c, base, id, sql)
		}
		ep, e := observeMySQLMaintenanceEndpoint(ctx, raw)
		if e != nil || !mysqlMaintenanceAdminEndpointMatches(current, ep, current.Administrator.User+"@localhost") {
			return errors.New("原维护客户端实例、端点或身份已变化")
		}
		a, present, e := mysqlMaintenanceAdminOwnAccount(ctx, current, raw)
		if e != nil || !present || a.Locked != "N" || a.AuthSHA != current.ReadyAuthSHA {
			return errors.New("原维护客户端认证摘要或创建标记已变化")
		}
		return nil
	}
	if e = verify(); e != nil {
		return mysqlBackupClient{}, e
	}
	return mysqlBackupClient{query: func(sql string) (string, error) {
		if e := verify(); e != nil {
			return "", e
		}
		return mysqlMaintenanceAdminQueryAt(ctx, base, id, sql)
	}, command: func(tool string, args []string, in io.Reader, out io.Writer) error {
		if !mysqlMaintenanceClientArgs(tool, args) {
			return errors.New("维护客户端参数不在受控清单")
		}
		if e := verify(); e != nil {
			return e
		}
		return mysqlMaintenanceAdminCommandAt(ctx, base, id, tool, args, in, out)
	}}, nil
}

func mysqlMaintenanceManagedBootstrapQuery(r mysqlMaintenanceAdminRecord) mysqlRestoreQuery {
	return mysqlMaintenanceManagedRootQuery(r)
}

func prepareManagedMySQLMaintenanceAdminAt(ctx context.Context, base string, op core.DatabaseOperation, consent mysqlRestoreMaintenanceConsent) (mysqlMaintenanceAdminRecord, error) {
	if !validDatabaseRestoreOperation(op) || consent.Format != 1 || consent.JobID != op.JobID || consent.ServerID != op.Server.ID || !core.ValidID(consent.AttemptID) || !consent.DisconnectClients || !consent.LockAccounts || !consent.PauseEvents {
		return mysqlMaintenanceAdminRecord{}, errors.New("缺少受管管理员完整原任务与全实例明确确认")
	}
	if old, e := readMySQLMaintenanceAdminAt(base, op.JobID); e == nil {
		if !sameOverwriteOperation(old.Operation, op) || old.Consent != consent {
			return old, errors.New("原受管维护任务或确认变化")
		}
		return old, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return old, e
	}
	release, ok := runtimecatalog.Find(op.Server.ReleaseID)
	if !ok || release.Family != "mysql" {
		return mysqlMaintenanceAdminRecord{}, errors.New("受管维护版本无效")
	}
	if _, e := LoadRuntime(release.ID); e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	if e := ensureMySQLMaintenanceManagedDirectoryAt(base); e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	f, e := openMySQLMaintenancePrivateFileAt(mysqlConfig(op.Server.ID), "root.cnf")
	if e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	f.Close()
	if e != nil || len(raw) > 4096 {
		return mysqlMaintenanceAdminRecord{}, errors.New("原root配置读取不完整")
	}
	clientSHA, e := wafNativeFileSHA(ctx, release.CLI(), 1<<30)
	if e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	dumpSHA, e := wafNativeFileSHA(ctx, release.Prefix()+"/bin/mysqldump", 1<<30)
	if e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	seed := mysqlMaintenanceAdminRecord{Operation: op, BootstrapConfigSHA: core.Hash(string(raw)), Target: mysqlMaintenanceAdminTarget{ClientSHA: clientSHA, DumpSHA: dumpSHA}}
	seed.Target.Endpoint.Socket = mysqlSocket(op.Server.ID)
	bootstrap := mysqlMaintenanceManagedBootstrapQuery(seed)
	ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
	if e != nil || ep.Actor != "root@localhost" || ep.Version != runtimecatalog.MySQLReportedVersion(release.Version) || ep.DataDir != mysqlDir(op.Server.ID)+"/data/" || ep.Socket != mysqlSocket(op.Server.ID) || ep.Port != op.Server.Port {
		return mysqlMaintenanceAdminRecord{}, errors.New("受管原root未绑定精确版本/目录/端口/socket")
	}
	return prepareMySQLMaintenanceAdminSourceAt(ctx, base, op, consent, mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: clientSHA, DumpSHA: dumpSHA}, seed.BootstrapConfigSHA, bootstrap)
}

// The installation state parent is root-owned 0750 and service-readable.
// Hold every protected ancestor, create ONLY the private leaf, and never chmod
// an existing installation directory to satisfy a stricter record reader.
func ensureMySQLMaintenanceManagedDirectoryAt(base string) error {
	parent, e := openMariaDBCredentialRoot(filepath.Dir(base))
	if e != nil {
		return e
	}
	defer parent.Close()
	e = unix.Mkdirat(int(parent.Fd()), filepath.Base(base), 0700)
	if e != nil && !errors.Is(e, unix.EEXIST) {
		return e
	}
	if e == nil {
		if e = parent.Sync(); e != nil {
			return e
		}
	}
	leaf, e := openMariaDBCredentialChild(parent, filepath.Base(base), true)
	if e != nil {
		return e
	}
	return leaf.Close()
}
