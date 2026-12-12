//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const mysqlRoot = "/etc/panel/mysql"
const mysqlJobs = "/var/lib/panel-executor/mysql-jobs"
const mysqlBackups = "/var/backups/panel/mysql"

type mysqlManifest struct {
	Server        core.DatabaseServer `json:"server"`
	Ready         bool                `json:"ready"`
	LastPortJobID string              `json:"last_port_job_id,omitempty"`
}
type mysqlJob struct {
	Operation     core.DatabaseOperation     `json:"operation"`
	Result        core.DatabaseResult        `json:"result"`
	DispatchAbort *mysqlRestoreDispatchAbort `json:"dispatch_abort,omitempty"`
	Recovery      *mysqlWholeRestoreRecovery `json:"whole_restore_recovery,omitempty"`
}
type mysqlCredential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func mysqlUser(id string) string   { return "ms" + id[:24] }
func mysqlDir(id string) string    { return "/srv/panel/mysql/" + id }
func mysqlConfig(id string) string { return mysqlRoot + "/" + id }
func mysqlSocket(id string) string { return "/run/panel-mysql-" + id + "/mysql.sock" }
func managedMySQLConfig(s core.DatabaseServer, r runtimecatalog.Release) string {
	return fmt.Sprintf("[mysqld]\nbasedir=%s\ndatadir=%s/data\nsocket=%s\npid-file=/run/panel-mysql-%s/mysql.pid\nport=%d\nbind-address=127.0.0.1\nmysqlx=OFF\nlog-error=%s/logs/error.log\ntmpdir=%s/tmp\nsecure-file-priv=NULL\nlocal-infile=OFF\npartial-revokes=ON\nskip-name-resolve\ninnodb-buffer-pool-size=128M\ninnodb-redo-log-capacity=64M\nmax-connections=20\ntable-open-cache=128\nperformance-schema=OFF\nskip-log-bin\ncharacter-set-server=utf8mb4\ncollation-server=utf8mb4_0900_ai_ci\n", r.Prefix(), mysqlDir(s.ID), mysqlSocket(s.ID), s.ID, s.Port, mysqlDir(s.ID), mysqlDir(s.ID))
}
func mysqlUnit(id string) string { return "panel-mysql@" + id + ".service" }
func writeJSON(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicWrite(path, b, 0600)
}
func readMySQL(id string) (mysqlManifest, error) {
	var m mysqlManifest
	if !core.ValidID(id) {
		return m, errors.New("无效实例标识")
	}
	b, e := os.ReadFile(mysqlConfig(id) + "/instance.json")
	if e == nil {
		e = json.Unmarshal(b, &m)
	}
	if e == nil && (!core.ValidDatabaseServer(m.Server) || m.Server.ID != id ||
		m.LastPortJobID != "" && !core.ValidID(m.LastPortJobID)) {
		e = errors.New("实例清单不匹配")
	}
	return m, e
}
func PrepareMySQLUser(id string) error {
	if !core.ValidID(id) {
		return errors.New("无效实例标识")
	}
	name := mysqlUser(id)
	if u, e := user.Lookup(name); e == nil {
		if u.Name != "panel-mysql-"+id {
			return errors.New("系统用户不属于该实例")
		}
		return nil
	}
	_, e := RunCommand(context.Background(), "/usr/sbin/useradd", "--system", "--user-group", "--no-create-home", "--home-dir", mysqlDir(id), "--shell", "/usr/sbin/nologin", "--comment", "panel-mysql-"+id, name)
	return e
}
func ServeMySQL(id string) error {
	lock, lockErr := runtimeUseLock()
	if lockErr != nil {
		return lockErr
	}
	defer lock.Close()
	m, e := readMySQL(id)
	if e != nil {
		return e
	}
	if err := verifyMySQLStorageBinding(m.Server, false); err != nil {
		return err
	}
	r, _ := runtimecatalog.Find(m.Server.ReleaseID)
	if _, e = LoadRuntime(r.ID); e != nil {
		return e
	}
	u, e := user.Lookup(mysqlUser(id))
	if e != nil {
		return e
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if e = os.Chown("/run/panel-mysql-"+id, uid, gid); e != nil {
		return e
	}
	binary := r.Prefix() + "/bin/mysqld"
	args := []string{binary, "--defaults-file=" + mysqlConfig(id) + "/my.cnf", "--user=" + mysqlUser(id)}
	if m.LastPortJobID != "" {
		args = append(args, "--port="+strconv.Itoa(m.Server.Port))
	}
	if !m.Ready {
		args = append(args, "--skip-networking", "--init-file="+mysqlConfig(id)+"/bootstrap.sql")
	} else {
		applyMySQLMemoryProtection(id)
	}
	return syscall.Exec(binary, args, []string{"PATH=/usr/bin:/bin", "LANG=C", "LD_LIBRARY_PATH=" + r.Prefix() + "/lib/private:" + r.Prefix() + "/lib"})
}

// This CLI is only available to the local root administrator, never as HTTP SQL.
func DatabaseCLI(id string, args []string) error {
	lock, lockErr := runtimeUseLock()
	if lockErr != nil {
		return lockErr
	}
	defer lock.Close()
	m, e := readMySQL(id)
	if e != nil {
		return e
	}
	r, _ := runtimecatalog.Find(m.Server.ReleaseID)
	cmd := exec.Command(r.CLI(), append([]string{"--defaults-file=" + mysqlConfig(id) + "/root.cnf"}, args...)...)
	cmd.Env = mysqlEnv(r)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if e := cmd.Start(); e != nil {
		return e
	}
	lock.Close()
	return cmd.Wait()
}
func mysqlEnv(r runtimecatalog.Release) []string {
	return []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/nonexistent", "MYSQL_HISTFILE=/dev/null", "LD_LIBRARY_PATH=" + r.Prefix() + "/lib/private:" + r.Prefix() + "/lib"}
}
func mysqlCommand(ctx context.Context, s core.DatabaseServer, program string, args []string, input io.Reader, output io.Writer) error {
	r, ok := runtimecatalog.Find(s.ReleaseID)
	if !ok || r.Family != "mysql" {
		return errors.New("无效 MySQL 版本")
	}
	if program != "mysql" && program != "mysqldump" {
		return errors.New("不允许的客户端")
	}
	argv := append([]string{"--defaults-file=" + mysqlConfig(s.ID) + "/root.cnf"}, args...)
	cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/"+program, argv...)
	cmd.Env = mysqlEnv(r)
	cmd.Stdin = input
	cmd.Stdout = output
	// SQL and passwords never enter task logs, argv or audit messages. MySQL may
	// quote input in stderr, so retain only the error number in API-facing errors.
	errbuf := &boundedBuffer{max: 2048}
	cmd.Stderr = errbuf
	cmd.WaitDelay = 2 * time.Second
	if e := cmd.Run(); e != nil {
		detail := ""
		for _, line := range strings.Split(errbuf.String(), "\n") {
			if strings.HasPrefix(line, "ERROR ") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					detail = " (MySQL " + fields[1] + ")"
				}
				break
			}
		}
		return fmt.Errorf("MySQL %s 执行失败%s: %w", program, detail, e)
	}
	return nil
}
func mysqlQuery(ctx context.Context, s core.DatabaseServer, sql string) (string, error) {
	out := &boundedBuffer{max: 65536}
	e := mysqlCommand(ctx, s, "mysql", []string{"--batch", "--skip-column-names", "--raw", "--binary-mode", "--default-character-set=utf8mb4"}, strings.NewReader(sql), out)
	if out.truncated && e == nil {
		e = errors.New("MySQL 查询输出超过核对限制")
	}
	return strings.TrimSpace(out.String()), e
}
func waitMySQL(ctx context.Context, s core.DatabaseServer) error {
	r, _ := runtimecatalog.Find(s.ReleaseID)
	for i := 0; i < 60; i++ {
		out, e := mysqlQuery(ctx, s, "SELECT @@version,@@port,@@datadir,@@socket;\n")
		if e == nil {
			fields := strings.Split(out, "\t")
			if len(fields) != 4 || fields[0] != runtimecatalog.MySQLReportedVersion(r.Version) || fields[2] != mysqlDir(s.ID)+"/data/" || fields[3] != mysqlSocket(s.ID) {
				return errors.New("实际 MySQL 版本、目录或 socket 不匹配")
			}
			m, er := readMySQL(s.ID)
			if er != nil {
				return er
			}
			if m.Ready && fields[1] != strconv.Itoa(s.Port) {
				return errors.New("实际 MySQL 端口不匹配")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("MySQL 未在期限内通过认证和实例参数检查，请核对实例日志")
}

func verifyMySQLInstanceStopped(ctx context.Context, run Command, unit string) error {
	raw, err := run(ctx, "/usr/bin/systemctl", "show", "--all", "-p",
		"Id,LoadState,ActiveState,SubState,MainPID,ControlPID,UnitFileState,Job", "--", unit)
	if err != nil {
		return fmt.Errorf("无法核对 MySQL 实例停机状态: %w", err)
	}
	expected := map[string]string{
		"Id": unit, "LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
		"MainPID": "0", "ControlPID": "0", "UnitFileState": "disabled", "Job": "",
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		want, exists := expected[key]
		if !ok || !exists || value != want {
			return errors.New("无法确认 MySQL 实例已停止、取消自启且无待处理服务作业")
		}
		delete(expected, key)
	}
	if len(expected) != 0 {
		return errors.New("MySQL 实例停机状态核对缺少字段")
	}
	return ctx.Err()
}

func stopMySQLInstance(ctx context.Context, run Command, unit string, add func(string)) error {
	_, commandErr := run(ctx, "/usr/bin/systemctl", "disable", "--now", unit)
	if err := verifyMySQLInstanceStopped(ctx, run, unit); err != nil {
		return errors.Join(commandErr, err)
	}
	if commandErr != nil {
		add("停机命令未正常返回，已独立确认实例停止且取消自启")
	}
	return nil
}

func ensureCredential(path, username string) (mysqlCredential, error) {
	return ensurePrivateMySQLCredential(path, username)
}
func prepareMySQL(ctx context.Context, s core.DatabaseServer, add func(string)) error {
	if !core.ValidDatabaseServer(s) {
		return errors.New("无效实例参数")
	}
	if _, e := LoadRuntime(s.ReleaseID); e != nil {
		return e
	}
	if e := os.MkdirAll(mysqlConfig(s.ID), 0700); e != nil {
		return e
	}
	m, e := readMySQL(s.ID)
	if e == nil {
		if m.Server.ReleaseID != s.ReleaseID || m.Server.Port != s.Port || m.Server.Name != s.Name {
			return errors.New("禁止修改既有实例版本或复用其他数据目录")
		}
		if m.Ready {
			if _, e = RunCommand(ctx, "/usr/bin/systemctl", "enable", "--now", mysqlUnit(s.ID)); e != nil {
				return e
			}
			return waitMySQL(ctx, s)
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else {
		m = mysqlManifest{Server: s}
		if e = writeJSON(mysqlConfig(s.ID)+"/instance.json", m); e != nil {
			return e
		}
	}
	listener, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port))
	if e != nil {
		return errors.New("目标 MySQL 端口已被使用")
	}
	listener.Close()
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "start", "panel-mysql-user@"+s.ID+".service"); e != nil {
		return e
	}
	u, e := user.Lookup(mysqlUser(s.ID))
	if e != nil {
		return e
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	for _, dir := range []string{mysqlDir(s.ID), mysqlDir(s.ID) + "/data", mysqlDir(s.ID) + "/logs", mysqlDir(s.ID) + "/tmp"} {
		if e = os.MkdirAll(dir, 0700); e != nil {
			return e
		}
		if e = ordinary(dir, true); e != nil {
			return e
		}
		if e = os.Chown(dir, uid, gid); e != nil {
			return e
		}
	}
	cfg := mysqlConfig(s.ID)
	if e = os.Chown(cfg, 0, gid); e != nil {
		return e
	}
	if e = os.Chmod(cfg, 0750); e != nil {
		return e
	}
	cred, e := ensureCredential(cfg+"/root.json", "root")
	if e != nil {
		return e
	}
	client := fmt.Sprintf("[client]\nuser=root\npassword=%s\nprotocol=SOCKET\nsocket=%s\n", cred.Password, mysqlSocket(s.ID))
	if e = atomicWrite(cfg+"/root.cnf", []byte(client), 0600); e != nil {
		return e
	}
	r, _ := runtimecatalog.Find(s.ReleaseID)
	config := managedMySQLConfig(s, r)
	if e = atomicWrite(cfg+"/my.cnf", []byte(config), 0640); e != nil {
		return e
	}
	if e = os.Chown(cfg+"/my.cnf", 0, gid); e != nil {
		return e
	}
	initSQL := "ALTER USER 'root'@'localhost' IDENTIFIED BY '" + cred.Password + "';\n"
	if e = atomicWrite(cfg+"/bootstrap.sql", []byte(initSQL), 0400); e != nil {
		return e
	}
	if e = os.Chown(cfg+"/bootstrap.sql", uid, gid); e != nil {
		return e
	}
	if _, e = os.Stat(mysqlDir(s.ID) + "/data/auto.cnf"); errors.Is(e, os.ErrNotExist) {
		entries, er := os.ReadDir(mysqlDir(s.ID) + "/data")
		if er != nil {
			return er
		}
		if len(entries) > 0 {
			return errors.New("数据目录非空且初始化未完成，拒绝覆盖，请核对恢复")
		}
		add("以独立系统用户初始化全新数据目录；初始化阶段不监听 TCP")
		cmd := exec.CommandContext(ctx, r.Prefix()+"/bin/mysqld", "--defaults-file="+cfg+"/my.cnf", "--initialize-insecure", "--user="+mysqlUser(s.ID))
		cmd.Env = mysqlEnv(r)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		cmd.WaitDelay = 2 * time.Second
		if e = cmd.Run(); e != nil {
			return fmt.Errorf("MySQL 初始化失败，请查看实例 error.log: %w", e)
		}
	} else if e != nil {
		return e
	}
	add("通过仅本机私有 socket 设置随机 root 密码并核对精确版本")
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "start", mysqlUnit(s.ID)); e != nil {
		return e
	}
	if e = waitMySQL(ctx, s); e != nil {
		return e
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "stop", mysqlUnit(s.ID)); e != nil {
		return e
	}
	m.Ready = true
	if e = writeJSON(cfg+"/instance.json", m); e != nil {
		return e
	}
	if e = os.Remove(cfg + "/bootstrap.sql"); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if _, e = RunCommand(ctx, "/usr/bin/systemctl", "enable", "--now", mysqlUnit(s.ID)); e != nil {
		return e
	}
	return waitMySQL(ctx, s)
}
func readOwnedDatabase(s core.DatabaseServer, id string) (core.Database, error) {
	var db core.Database
	if !core.ValidDatabaseServer(s) || !core.ValidID(id) {
		return db, errors.New("无效数据库标识")
	}
	root, e := openMariaDBCredentialRoot(mysqlRoot)
	if e != nil {
		return db, e
	}
	defer root.Close()
	return readOwnedDatabaseAt(root, s.ID, id)
}
func createMySQLDatabase(ctx context.Context, s core.DatabaseServer, db core.Database) error {
	if !core.ValidID(db.ID) || db.ServerID != s.ID || !core.ValidDatabaseName(db.Name) || db.Username != "db_"+db.ID[:20] {
		return errors.New("无效数据库参数")
	}
	if e := requireMySQLLiteralGrants(ctx, s); e != nil {
		return e
	}
	dir := mysqlConfig(s.ID) + "/databases"
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	old, e := readOwnedDatabase(s, db.ID)
	if e == nil {
		if old.Name != db.Name || old.Username != db.Username {
			return errors.New("数据库标识已被使用")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else {
		count, e := mysqlQuery(ctx, s, "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n")
		if e != nil {
			return e
		}
		if count != "0" {
			return errors.New("实例已有未由该任务创建的同名数据库")
		}
		if e = writeJSON(dir+"/"+db.ID+".json", db); e != nil {
			return e
		}
	}
	cred, e := ensureCredential(dir+"/"+db.ID+".credential.json", db.Username)
	if e != nil {
		return e
	}
	sql := "CREATE DATABASE IF NOT EXISTS `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n"
	for _, host := range []string{"localhost", "127.0.0.1"} {
		sql += "CREATE USER IF NOT EXISTS '" + db.Username + "'@'" + host + "' IDENTIFIED BY '" + cred.Password + "';\nGRANT ALL PRIVILEGES ON `" + db.Name + "`.* TO '" + db.Username + "'@'" + host + "';\n"
	}
	_, e = mysqlQuery(ctx, s, sql)
	return e
}
func backupMySQL(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) (core.DatabaseBackup, error) {
	return backupMySQLSnapshot(ctx, s, db, b, core.MySQLSnapshotTransaction)
}
func backupMySQLSnapshot(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, mode string) (core.DatabaseBackup, error) {
	return backupMySQLSnapshotAt(ctx, mysqlBackups, s, db, b, mode)
}

// The production callers always pass mysqlBackups. Keeping the private storage
// dependency separate permits real SQL rehearsals without writing the registered
// archive store; it is not a request parameter or an environment override.
func backupMySQLSnapshotAt(ctx context.Context, base string, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, mode string) (core.DatabaseBackup, error) {
	return backupMySQLSnapshotWithClientAt(base, s, db, b, mode, managedMySQLBackupClient(ctx, s))
}
func backupMySQLSnapshotWithClientAt(base string, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, mode string, client mysqlBackupClient) (core.DatabaseBackup, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return b, errors.New("备份根目录无效")
	}
	if !core.ValidID(b.ID) || b.DatabaseID != db.ID || b.ServerID != s.ID {
		return b, errors.New("无效备份归属")
	}
	dir := filepath.Join(base, s.ID)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return b, e
	}
	meta := dir + "/" + b.ID + ".json"
	path := dir + "/" + b.ID + ".sql"
	if raw, e := os.ReadFile(meta); e == nil {
		var old core.DatabaseBackup
		if e = json.Unmarshal(raw, &old); e != nil {
			return b, e
		}
		if old.ID != b.ID || old.DatabaseID != db.ID || old.ServerID != s.ID || core.ValidateDatabaseBackupProvenance(old) != nil || (old.Provenance != nil && (old.Provenance.SnapshotMode != mode || old.Provenance.DatabaseName != db.Name)) {
			return b, errors.New("备份记录不匹配")
		}
		return old, verifyMySQLBackupAt(base, old)
	} else if !errors.Is(e, os.ErrNotExist) {
		return b, e
	}
	provenance, e := captureMySQLBackupProvenanceWithClient(s, db, mode, client)
	if e != nil {
		return b, e
	}
	f, e := os.OpenFile(path+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return b, e
	}
	defer os.Remove(path + ".part")
	h := sha256.New()
	out := &limitBackupWriter{w: io.MultiWriter(f, h), remaining: 4 * 1024 * 1024 * 1024}
	e = client.command("mysqldump", []string{"--single-transaction", "--default-character-set=utf8mb4", "--routines", "--triggers", "--events", "--set-gtid-purged=OFF", "--no-tablespaces", "--column-statistics=0", db.Name}, nil, out)
	if e == nil {
		// These observations detect visible metadata/tool changes, not every DDL
		// race. The manifest explicitly retains the no-concurrent-DDL condition.
		after, err := captureMySQLBackupProvenanceWithClient(s, db, mode, client)
		if err != nil {
			e = err
		} else {
			after.StartedAt, after.CompletedAt = provenance.StartedAt, provenance.CompletedAt
			if *after != *provenance {
				e = errors.New("备份期间数据库结构、选项或工具发生变化；拒绝交付清单")
			}
		}
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return b, e
	}
	if ce != nil {
		return b, ce
	}
	if e = os.Rename(path+".part", path); e != nil {
		return b, e
	}
	b.Bytes = 4*1024*1024*1024 - out.remaining
	b.SHA256 = hex.EncodeToString(h.Sum(nil))
	r, _ := runtimecatalog.Find(s.ReleaseID)
	b.Version = r.Version
	provenance.CompletedAt = core.Now()
	b.Provenance = provenance
	if e = core.ValidateDatabaseBackupProvenance(b); e != nil {
		return b, e
	}
	if b.CreatedAt == "" {
		b.CreatedAt = core.Now()
	}
	return b, writeJSON(meta, b)
}

type limitBackupWriter struct {
	w         io.Writer
	remaining int64
}

func (w *limitBackupWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > w.remaining {
		return 0, errors.New("备份超过当前 4 GiB 限制")
	}
	n, e := w.w.Write(b)
	w.remaining -= int64(n)
	return n, e
}
func verifyMySQLBackup(b core.DatabaseBackup) error {
	return verifyMySQLBackupAt(mysqlBackups, b)
}
func verifyMySQLBackupAt(base string, b core.DatabaseBackup) error {
	if filepath.Clean(base) != base {
		return errors.New("备份目录无效")
	}
	if err := core.ValidateDatabaseBackupProvenance(b); err != nil {
		return err
	}
	f, _, err := openVerifiedBackup(context.Background(), base, b)
	if err != nil {
		return err
	}
	return f.Close()
}
func restoreMySQL(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) error {
	return restoreMySQLAt(ctx, mysqlBackups, s, db, b)
}
func restoreMySQLAt(ctx context.Context, base string, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) error {
	r, _ := runtimecatalog.Find(s.ReleaseID)
	if b.DatabaseID != db.ID || b.ServerID != s.ID || b.Version != r.Version {
		return errors.New("备份不属于该数据库和精确版本；跨版本请走迁移")
	}
	if e := verifyMySQLBackupAt(base, b); e != nil {
		return e
	}
	// Bind the persisted manifest before any destructive statement, rather than
	// trusting a caller-supplied charset or reconstructing it from today's server.
	file, actual, e := openVerifiedBackup(ctx, base, b)
	if e != nil {
		return e
	}
	defer file.Close()
	charset, collation, e := mysqlRestoreSchemaOptions(ctx, s, db, actual)
	if e != nil {
		return e
	}
	_, e = mysqlQuery(ctx, s, "DROP DATABASE `"+db.Name+"`; CREATE DATABASE `"+db.Name+"` CHARACTER SET "+charset+" COLLATE "+collation+";\n")
	if e != nil {
		return e
	}
	return mysqlCommand(ctx, s, "mysql", []string{"--binary-mode", "--database=" + db.Name}, file, io.Discard)
}
func readMySQLJob(id string) (mysqlJob, error) {
	var j mysqlJob
	if !core.ValidID(id) {
		return j, errors.New("无效任务标识")
	}
	root, e := importRoot(mysqlJobs)
	if e != nil {
		return j, e
	}
	defer root.Close()
	f, e := openImportFile(root, id+".json")
	if e != nil {
		return j, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
	if e != nil {
		return j, e
	}
	if len(b) > 2*1024*1024 {
		return j, errors.New("数据库任务记录超过限制")
	}
	e = json.Unmarshal(b, &j)
	if e == nil && j.DispatchAbort != nil && !validMySQLRestoreDispatchAbort(j.Operation, *j.DispatchAbort) {
		e = errors.New("原派发取消记录损坏，未接管任务")
	}
	if e == nil && j.Recovery != nil && !validMySQLWholeRecovery(j.Operation, *j.Recovery) {
		e = errors.New("原独立恢复意图损坏，未接管任务")
	}
	if e == nil && j.Recovery != nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(b, &fields) != nil || decodeNginxGuardObject(fields["whole_restore_recovery"], &mysqlWholeRestoreRecovery{}) != nil {
			e = errors.New("原独立恢复意图包含未知字段")
		}
	}
	return j, e
}
func databaseJobUnit(op core.DatabaseOperation) string {
	if op.Action == core.MySQLStorageMoveAction {
		return mysqlStorageJobUnit(op)
	}
	return "panel-mysql-job@" + op.JobID + ".service"
}

func RunDatabaseJob(id string) (ret error) {
	j, e := readMySQLJob(id)
	if e != nil {
		return e
	}
	if j.DispatchAbort != nil {
		_, e := observeMySQLDispatchAbortAt(managedMySQLMaintenanceFS(), j)
		return e // Durable cancellation can never reach an executable branch.
	}
	if e = mysqlWholeRecoveryProducerFence(j); e != nil {
		return e
	}
	if core.WholeInstanceDatabaseRestore(j.Operation.Restore) {
		lease, e := mysqlRestoreProtocolLease(j.Operation)
		if e != nil {
			return e
		}
		defer lease.Close()
	}
	op := j.Operation
	if op.JobID != id || !core.ValidDatabaseServer(op.Server) {
		return errors.New("任务参数无效")
	}
	if !op.ValidStorageMove() {
		return errors.New("MySQL 数据迁移参数无效")
	}
	if !op.ValidPortChange() {
		return errors.New("MySQL 端口修改参数与任务不匹配")
	}
	if !core.ValidMySQLSnapshotMode(op.BackupConsistency) || (op.Action != "backup_database" && op.BackupConsistency != "") {
		return errors.New("备份一致性参数与任务不匹配")
	}
	if core.WholeInstanceDatabaseRestore(op.Restore) {
		runtimeLock, err := runtimeUseLock()
		if err != nil {
			return err
		}
		defer runtimeLock.Close()
		archiveLock, err := lockMySQLBackupUse(false)
		if err != nil {
			return err
		}
		defer archiveLock.Close()
	}
	if e = os.MkdirAll(mysqlRoot, 0755); e != nil {
		return e
	}
	ids := []string{op.Server.ID}
	if op.Action == "migrate_database" {
		if !core.ValidDatabaseServer(op.TargetServer) || op.TargetServer.ID == op.Server.ID {
			return errors.New("无效迁移目标")
		}
		ids = append(ids, op.TargetServer.ID)
	}
	sort.Strings(ids)
	for _, serverID := range ids {
		lock, er := os.OpenFile(mysqlJobs+"/"+serverID+".lock", os.O_CREATE|os.O_RDWR, 0600)
		if er != nil {
			return er
		}
		defer lock.Close()
		if er = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); er != nil {
			return er
		}
		defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	for _, serverID := range ids {
		if e = checkMySQLWholeRestoreInstanceUseAt(context.Background(), managedMySQLMaintenanceFS(), serverID, op.JobID); e != nil {
			return e
		}
	}
	if op.Action == "restore_database" && op.Restore != nil {
		latest, err := readMySQLJob(id)
		if err != nil {
			return err
		}
		if !sameOverwriteOperation(latest.Operation, op) {
			return errors.New("原恢复任务载荷已变化")
		}
		if e = mysqlWholeRecoveryProducerFence(latest); e != nil {
			return e
		}
		if core.WholeInstanceDatabaseRestore(op.Restore) {
			if _, proofErr := readMySQLWholeNoWorkAt(managedMySQLMaintenanceFS(), op); proofErr == nil {
				return publishMySQLWholeNoWorkAt(managedMySQLMaintenanceFS(), op)
			} else if !errors.Is(proofErr, os.ErrNotExist) {
				return proofErr
			}
			if _, proofErr := readMySQLPreMaintenanceAt(managedMySQLMaintenanceFS(), op); proofErr == nil {
				_, publishErr := publishMySQLRestoreCleanupPendingAt(managedMySQLMaintenanceFS(), op)
				return publishErr
			} else if !errors.Is(proofErr, os.ErrNotExist) {
				return proofErr
			}
		}
		// An independent guard can close an unstarted dispatch before this late
		// process enters the lock. Terminal original results fence it from SQL.
		if latest.Result.State == "failed" || latest.Result.State == "succeeded" || latest.Result.State == core.DatabaseRestoreCleanupPending {
			return nil
		}
	}

	j.Result = core.DatabaseResult{State: "running", Steps: []core.Step{}}
	add := func(msg string) {
		j.Result.Steps = append(j.Result.Steps, core.Step{Time: core.Now(), Message: msg})
		_ = writeJSON(mysqlJobs+"/"+id+".json", j)
	}
	defer func() {
		if core.WholeInstanceDatabaseRestore(op.Restore) {
			finishCtx, finishCancel := context.WithTimeout(context.Background(), 20*time.Minute)
			defer finishCancel()
			ret = finishMySQLWholeRestoreJobAt(finishCtx, managedMySQLMaintenanceFS(), op, ret, func(c context.Context) (core.DatabaseResult, error) {
				return finishManagedMySQLWholeRestore(c, op)
			})
			return
		}
		if ret != nil {
			j.Result.State = "failed"
			j.Result.Error = ret.Error()
			add(ret.Error())
		} else {
			j.Result.State = "succeeded"
		}
		if e := writeJSON(mysqlJobs+"/"+id+".json", j); ret == nil {
			ret = e
		}
	}()
	duration := 25 * time.Minute
	if op.Action == core.MySQLStorageMoveAction {
		duration = 55 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	add("核对实例、精确版本、任务归属与独立执行锁")
	if op.Action == "create_instance" {
		if e = prepareMySQL(ctx, op.Server, add); e != nil {
			return e
		}
		j.Result.ServerStatus = "running"
		add("实际 SQL 认证、版本、端口、socket 和数据目录检查通过")
		return nil
	}
	if op.Action == core.MySQLStorageMoveAction {
		runtimeLease, err := runtimeUseLock()
		if err != nil {
			return err
		}
		defer runtimeLease.Close()
		return moveStoppedMySQLStorage(ctx, op, add)
	}
	if op.Action != "stop_instance" {
		systemdWillAttach := op.Action == "start_instance" || op.Action == "restart_instance"
		if err := verifyMySQLStorageBinding(op.Server, systemdWillAttach); err != nil {
			return err
		}
	}
	if op.Action == core.MySQLPortChangeAction {
		j.Result.ServerPort, e = changeStoppedMySQLPort(ctx, op)
		if e != nil {
			return e
		}
		j.Result.ServerStatus = "stopped"
		add("新端口已经保存；启动实例后使用新端口连接")
		return nil
	}
	m, e := readMySQL(op.Server.ID)
	if e != nil {
		return e
	}
	if !m.Ready || m.Server.ReleaseID != op.Server.ReleaseID || m.Server.Port != op.Server.Port {
		return errors.New("实例清单不匹配或初始化未完成")
	}
	switch op.Action {
	case "start_instance", "stop_instance", "restart_instance":
		action := strings.TrimSuffix(op.Action, "_instance")
		args := []string{action, mysqlUnit(op.Server.ID)}
		if action == "start" {
			args = []string{"enable", "--now", mysqlUnit(op.Server.ID)}
		}
		if action == "stop" {
			if e = stopMySQLInstance(ctx, RunCommand, mysqlUnit(op.Server.ID), add); e != nil {
				return e
			}
			j.Result.ServerStatus = "stopped"
		} else {
			if _, e = RunCommand(ctx, "/usr/bin/systemctl", args...); e != nil {
				return e
			}
			if e = waitMySQL(ctx, op.Server); e != nil {
				return e
			}
			j.Result.ServerStatus = "running"
		}
		add("实例服务操作与实际状态核对完成")
	case "quarantine_database", "recover_database":
		if e = runDatabaseLifecycle(ctx, op, add); e != nil {
			return e
		}
	case "migrate_database":
		backup, er := migrateMySQL(ctx, op, add)
		j.Result.Backup = backup
		if er != nil {
			return er
		}
	case "migrate_mariadb_database":
		if e = migrateMariaDBToMySQL(ctx, op, add); e != nil {
			return e
		}
	case "create_account", "update_account", "rotate_account", "enable_account", "disable_account", "quarantine_account", "restore_account":
		if e = runMySQLAccountJob(ctx, op, add); e != nil {
			return e
		}
	case "import_database":
		if e = importMySQL(ctx, op, add); e != nil {
			return e
		}
	case "overwrite_database":
		j.Result.Backup, j.Result.DatabaseStatus, e = runDatabaseOverwrite(ctx, op, add)
		if e != nil {
			return e
		}
	case "create_database":
		if e = createMySQLDatabase(ctx, op.Server, op.Database); e != nil {
			return e
		}
		add("数据库与独立应用账号创建完成，权限限定于该数据库")
	case "restore_database":
		j.Result.Backup, j.Result.DatabaseStatus, e = runDatabaseRestore(ctx, op, add)
		if e != nil {
			return e
		}
	case "backup_database":
		db, e := readOwnedDatabase(op.Server, op.Database.ID)
		if e != nil {
			return e
		}
		if db.Name != op.Database.Name {
			return errors.New("数据库名称不匹配")
		}
		j.Result.Backup, e = runMySQLBackup(ctx, op.Server, db, op.Backup, op.BackupConsistency)
		if e != nil {
			return e
		}
		if j.Result.Backup.Provenance == nil {
			add("已核对原历史备份大小和 SHA-256；该副本未记录来源信息，不补写历史值")
		} else if j.Result.Backup.Provenance.SnapshotMode == core.MySQLSnapshotReadLock {
			add("持有实例读锁的逻辑备份完成；已记录工具、字符集、恢复条件和 SHA-256，读锁已释放")
		} else {
			add("事务逻辑备份完成；一致性仅覆盖 InnoDB，期间须无并发 DDL；已记录工具、字符集、非事务表数量及 SHA-256")
		}
	default:
		return errors.New("不允许的数据库任务类型")
	}
	return nil
}
func mysqlRoutes(m *http.ServeMux) {
	mysqlDiagnosticsRoutes(m)
	mysqlMemoryProtectionRoutes(m)
	mysqlBinaryLogRoutes(m)
	mysqlTuning(m)
	m.HandleFunc("POST /v1/databases/jobs/{id}/restore-cleanup", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			respond(w, 400, map[string]string{"error": "原独立清理只接受固定任务ID，不接附加载荷"})
			return
		}
		job, e := readMySQLJob(r.PathValue("id"))
		if e != nil {
			respond(w, 409, map[string]string{"error": "原任务不可核对"})
			return
		}
		if _, e = readMySQLMaintenancePendingAuthorityAt(managedMySQLMaintenanceFS(), job.Operation, job); e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		status, e := StartMySQLMaintenanceCleanup(r.Context(), job.Operation.JobID, false)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, status)
	})
	mysqlOverwriteRoutes(m)
	mysqlRestoreAbortRoutes(m)
	mysqlRestoreProtocolRoutes(m)
	mysqlWholeRecoveryRoutes(m)
	mysqlBackupDownloadRoutes(m)
	mysqlImportRoutes(m)
	mysqlAccountRoutes(m)
	databaseLifecycleRoutes(m)
	m.HandleFunc("POST /v1/databases/jobs", func(w http.ResponseWriter, r *http.Request) {
		var op core.DatabaseOperation
		if !readJSON(w, r, &op) {
			return
		}
		if !core.ValidID(op.JobID) || !core.ValidDatabaseServer(op.Server) {
			respond(w, 400, map[string]string{"error": "数据库任务参数无效"})
			return
		}
		if !core.ValidMySQLSnapshotMode(op.BackupConsistency) || (op.Action != "backup_database" && op.BackupConsistency != "") {
			respond(w, 400, map[string]string{"error": "备份一致性参数与任务不匹配"})
			return
		}
		if !op.ValidStorageMove() {
			respond(w, 400, map[string]string{"error": "MySQL 数据迁移参数无效"})
			return
		}
		if !op.ValidPortChange() {
			respond(w, 400, map[string]string{"error": "MySQL 端口修改参数无效"})
			return
		}
		switch op.Action {
		case core.MySQLPortChangeAction, core.MySQLStorageMoveAction, "create_instance", "start_instance", "stop_instance", "restart_instance", "create_database", "backup_database", "restore_database", "migrate_database", "migrate_mariadb_database", "import_database", "overwrite_database", "create_account", "update_account", "rotate_account", "enable_account", "disable_account", "quarantine_account", "restore_account", "quarantine_database", "recover_database":
		default:
			respond(w, 400, map[string]string{"error": "操作不允许"})
			return
		}
		if op.Action == "restore_database" && !validDatabaseRestoreOperation(op) {
			respond(w, 400, map[string]string{"error": "恢复任务缺少有效原修订、备份或明确确认"})
			return
		}
		if op.RestoreRuntime != nil && (op.Action != "restore_database" || !core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime)) {
			respond(w, 400, map[string]string{"error": "恢复运行协议与操作不匹配"})
			return
		}
		// Only a complete matching installed package may admit full restore,
		// before any directory/lock write. Cancellation stays non-executable.
		if op.Action == "restore_database" && core.WholeInstanceDatabaseRestore(op.Restore) {
			lease, e := mysqlRestoreProtocolLease(op)
			if e != nil {
				respond(w, 409, map[string]string{"error": e.Error()})
				return
			}
			defer lease.Close()
		}
		if e := ensureMySQLMaintenanceManagedDirectoryAt(mysqlJobs); e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		admission, lockErr := lockMySQLJobAdmissionAt(mysqlJobs, op.JobID)
		if lockErr != nil {
			respond(w, 409, map[string]string{"error": lockErr.Error()})
			return
		}
		defer admission.Close()
		if prior, err := readMySQLJob(op.JobID); err == nil && prior.DispatchAbort != nil {
			if !sameOverwriteOperation(prior.Operation, op) {
				respond(w, 409, map[string]string{"error": "原取消任务载荷变化"})
				return
			}
			view, err := observeMySQLDispatchAbortAt(managedMySQLMaintenanceFS(), prior)
			if err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			respond(w, 202, view)
			return
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		lock, lockErr := runtimeUseLock()
		if lockErr != nil {
			respond(w, 409, map[string]string{"error": lockErr.Error()})
			return
		}
		defer lock.Close()
		releases := []string{op.Server.ReleaseID}
		if op.Action == "migrate_database" {
			releases = append(releases, op.TargetServer.ReleaseID)
		}
		if op.Action == "migrate_mariadb_database" && op.SourceMariaDB != nil {
			releases = append(releases, op.SourceMariaDB.Instance.ReleaseID)
		}
		for _, release := range releases {
			if _, e := LoadRuntime(release); e != nil {
				respond(w, 409, map[string]string{"error": "任务引用的运行环境未完整安装"})
				return
			}
		}
		if e := os.MkdirAll(mysqlJobs, 0700); e != nil {
			respond(w, 500, map[string]string{"error": e.Error()})
			return
		}
		old, e := readMySQLJob(op.JobID)
		if e == nil {
			a, _ := json.Marshal(old.Operation)
			b, _ := json.Marshal(op)
			if string(a) != string(b) {
				respond(w, 409, map[string]string{"error": "任务参数已变化"})
				return
			}
			if op.Action == "restore_database" {
				respond(w, 202, old.Result)
				return
			}
			active, _ := RunCommand(r.Context(), "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", databaseJobUnit(op))
			if old.Result.State == "succeeded" || strings.TrimSpace(active) == "activating" || strings.TrimSpace(active) == "active" {
				respond(w, 202, old.Result)
				return
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			respond(w, 500, map[string]string{"error": e.Error()})
			return
		}
		instanceIDs := []string{op.Server.ID}
		if core.ValidID(op.TargetServer.ID) {
			instanceIDs = append(instanceIDs, op.TargetServer.ID)
		}
		for _, serverID := range instanceIDs {
			if e = checkMySQLWholeRestoreInstanceUseAt(r.Context(), managedMySQLMaintenanceFS(), serverID, op.JobID); e != nil {
				respond(w, 409, map[string]string{"error": e.Error()})
				return
			}
		}
		j := mysqlJob{Operation: op, Result: core.DatabaseResult{State: "queued", Steps: []core.Step{}}}
		if e = writeJSON(mysqlJobs+"/"+op.JobID+".json", j); e == nil {
			if op.Action == core.MySQLStorageMoveAction {
				e = startMySQLStorageJob(r.Context(), op)
			} else {
				_, e = RunCommand(r.Context(), "/usr/bin/systemctl", "start", "--no-block", databaseJobUnit(op))
			}
		}
		if e != nil {
			respond(w, 500, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, j.Result)
	})
	m.HandleFunc("GET /v1/databases/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		j, e := readMySQLJob(r.PathValue("id"))
		if e != nil {
			if errors.Is(e, os.ErrNotExist) {
				respond(w, 404, map[string]string{"error": "任务不存在"})
			} else {
				respond(w, 409, map[string]string{"error": "原数据库任务记录不可核对"})
			}
			return
		}
		if core.WholeInstanceDatabaseRestore(j.Operation.Restore) {
			if view, proofErr := observeMySQLWholeNoWorkAt(managedMySQLMaintenanceFS(), j.Operation); proofErr == nil {
				respond(w, 200, view)
				return
			} else if !errors.Is(proofErr, os.ErrNotExist) {
				respond(w, 409, map[string]string{"error": proofErr.Error()})
				return
			}
		}
		if j.Result.State == "running" || j.Result.State == "queued" {
			active, _ := RunCommand(r.Context(), "/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", databaseJobUnit(j.Operation))
			if strings.TrimSpace(active) == "failed" || strings.TrimSpace(active) == "inactive" {
				// A oneshot can become inactive in the narrow interval between its
				// final atomic journal publish and this status read. Re-read the
				// journal before classifying the task as interrupted.
				for attempt := 0; attempt < 5; attempt++ {
					time.Sleep(100 * time.Millisecond)
					latest, er := readMySQLJob(j.Operation.JobID)
					if er == nil {
						j = latest
					}
					if j.Result.State == "succeeded" || j.Result.State == "failed" {
						break
					}
				}
				if j.Result.State == "running" || j.Result.State == "queued" {
					j.Result.State = "failed"
					j.Result.Error = "数据库执行进程已停止，可核对后重试"
				}
			}
		}
		if j.Operation.Action == core.MySQLPortChangeAction && j.Result.State == "failed" {
			j.Result = observeInterruptedMySQLPortChange(r.Context(), j.Operation, j.Result)
		}
		if j.Result.State == core.DatabaseRestoreCleanupPending {
			view, err := observeMySQLRestoreCleanupResultAt(r.Context(), managedMySQLMaintenanceFS(), j.Operation)
			if err != nil {
				respond(w, 409, map[string]string{"error": err.Error()})
				return
			}
			respond(w, 200, view)
			return
		}
		respond(w, 200, j.Result)
	})
	m.HandleFunc("GET /v1/databases", func(w http.ResponseWriter, r *http.Request) {
		out := []map[string]any{}
		entries, _ := os.ReadDir(mysqlRoot)
		for _, entry := range entries {
			m, e := readMySQL(entry.Name())
			if e != nil {
				continue
			}
			status, _ := RunCommand(r.Context(), "/usr/bin/systemctl", "is-active", mysqlUnit(m.Server.ID))
			item := map[string]any{"id": m.Server.ID, "service_state": strings.TrimSpace(status), "port": m.Server.Port, "release_id": m.Server.ReleaseID, "data_dir": mysqlDir(m.Server.ID) + "/data", "socket": mysqlSocket(m.Server.ID), "system_user": mysqlUser(m.Server.ID)}
			if release, ok := runtimecatalog.Find(m.Server.ReleaseID); ok {
				item["expected_version"] = runtimecatalog.MySQLReportedVersion(release.Version)
			}
			if strings.TrimSpace(status) == "active" && m.Ready {
				q, e := mysqlInspectionQuery(r.Context(), m.Server, "SELECT @@version,@@port;\n")
				switch {
				case errors.Is(e, errMySQLInspectionDeferred):
					item["inspection_deferred"] = true
				case e == nil:
					version, port, found := strings.Cut(q, "\t")
					actualPort, err := strconv.Atoi(port)
					item["authenticated"] = found && err == nil
					item["version"] = version
					if found && err == nil {
						item["port"] = actualPort
					}
				default:
					item["authenticated"] = false
				}
			}
			out = append(out, item)
		}
		respond(w, 200, map[string]any{"servers": out})
	})
	m.HandleFunc("POST /v1/databases/credentials", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ServerID   string `json:"server_id"`
			DatabaseID string `json:"database_id"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		m, e := readMySQL(in.ServerID)
		if e != nil {
			respond(w, 404, map[string]string{"error": "实例不存在"})
			return
		}
		db, e := readOwnedDatabase(m.Server, in.DatabaseID)
		if e != nil {
			respond(w, 404, map[string]string{"error": "数据库不存在"})
			return
		}
		if db.Status == "importing" || db.Status == "quarantined" {
			respond(w, 409, map[string]string{"error": "数据库导入尚未完成或已移入回收站"})
			return
		}
		cred, e := readDatabaseLifecycleCredential(m.Server, db)
		if e != nil {
			respond(w, 500, map[string]string{"error": "读取私有凭据失败"})
			return
		}
		respond(w, 200, map[string]string{"username": cred.Username, "password": cred.Password, "host": "127.0.0.1", "port": strconv.Itoa(m.Server.Port), "database": db.Name, "socket": mysqlSocket(m.Server.ID)})
	})
}

func verifyMySQLBackupContext(ctx context.Context, b core.DatabaseBackup) error {
	if err := core.ValidateDatabaseBackupProvenance(b); err != nil {
		return err
	}
	f, _, err := openVerifiedBackup(ctx, mysqlBackups, b)
	if err != nil {
		return err
	}
	return f.Close()
}
