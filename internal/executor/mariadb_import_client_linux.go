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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Inspect every parent through held descriptors. Service-readable instance
// directories (0750) are allowed, but none may be writable by another user.
func openMariaDBCredentialRoot(base string) (*os.File, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base || base == "/" {
		return nil, errors.New("MariaDB 凭据目录无效")
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	dir := os.NewFile(uintptr(fd), "/")
	for _, part := range strings.Split(strings.TrimPrefix(base, "/"), "/") {
		next, e := openMariaDBCredentialChild(dir, part, false)
		dir.Close()
		if e != nil {
			return nil, e
		}
		dir = next
	}
	return dir, nil
}
func openMariaDBCredentialChild(parent *os.File, name string, private bool) (*os.File, error) {
	if parent == nil || name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsRune(name, 0) {
		return nil, errors.New("MariaDB 凭据目录分量无效")
	}
	fd, e := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	dir := os.NewFile(uintptr(fd), name)
	st, e := dir.Stat()
	if e == nil {
		s, ok := st.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 || !st.IsDir() || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
			e = errors.New("MariaDB 凭据目录归属或权限不可信")
		}
	}
	if e != nil {
		dir.Close()
		return nil, e
	}
	return dir, nil
}
func readMariaDBDatabaseAt(root *os.File, instanceID, id string) (mariaDBDatabaseManifest, error) {
	var m mariaDBDatabaseManifest
	if root == nil || !core.ValidID(instanceID) || !core.ValidID(id) {
		return m, errors.New("MariaDB 数据库标识无效")
	}
	cfg, e := openMariaDBCredentialChild(root, instanceID, false)
	if e != nil {
		return m, e
	}
	defer cfg.Close()
	dir, e := openMariaDBCredentialChild(cfg, "databases", true)
	if e != nil {
		return m, e
	}
	defer dir.Close()
	f, e := openPrivateBackupFile(dir, id+".json")
	if e != nil {
		return m, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return m, e
	}
	if st.Size() < 1 || st.Size() > 16384 {
		return m, errors.New("MariaDB 凭据清单大小无效")
	}
	dec := json.NewDecoder(io.LimitReader(f, 16385))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&m); e != nil {
		return m, errors.New("MariaDB 凭据清单格式无效")
	}
	var extra any
	if e = dec.Decode(&extra); e != io.EOF {
		return m, errors.New("MariaDB 凭据清单包含额外数据")
	}
	if m.Database.ID != id || m.Database.InstanceID != instanceID || core.ValidateMariaDBDatabase(m.Database) != nil || m.Database.RecoveryState != "" || m.Database.RecoveryOperationID != "" || m.Database.Username != "mdb_"+id[:20] || len(m.Password) != 64 || !core.ValidID(m.Password[:32]) || !core.ValidID(m.Password[32:]) {
		return m, errors.New("MariaDB 数据库清单不匹配")
	}
	return m, nil
}

func mariaDBLiteralGrant(name string) string { return strings.ReplaceAll(name, "_", `\_`) }

// SHOW GRANTS may contain password hashes: only return a classification, never
// echo its text in an API error. Roles, PROXY, extra hosts, global privileges,
// GRANT OPTION and unrelated schemas are not an acceptable upload boundary.
func validateMariaDBImportGrants(raw string, d core.MariaDBDatabase, host string) (bool, error) {
	bad := errors.New("MariaDB 导入账号存在额外权限或授权不符，请管理员检查账号授权；数据库未改变")
	if len(raw) > 16384 || !core.ValidDatabaseName(d.Name) || !core.ValidID(d.ID) || d.Username != "mdb_"+d.ID[:20] || host != "localhost" && host != "127.0.0.1" {
		return false, bad
	}
	account := "`" + d.Username + "`@`" + host + "`"
	usage := "GRANT USAGE ON *.* TO " + account
	literal := "GRANT ALL PRIVILEGES ON `" + mariaDBLiteralGrant(d.Name) + "`.* TO " + account
	legacy := "GRANT ALL PRIVILEGES ON `" + d.Name + "`.* TO " + account
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) != 2 {
		return false, bad
	}
	seenUsage, seenDB, old := false, false, false
	for _, line := range lines {
		if strings.Contains(line, "WITH GRANT OPTION") {
			return false, bad
		}
		switch {
		case line == usage || strings.HasPrefix(line, usage+" IDENTIFIED "):
			if seenUsage {
				return false, bad
			}
			seenUsage = true
		case line == literal:
			if seenDB {
				return false, bad
			}
			seenDB = true
		case line == legacy:
			if seenDB {
				return false, bad
			}
			seenDB = true
			old = true
		default:
			return false, bad
		}
	}
	if !seenUsage || !seenDB {
		return false, bad
	}
	return old, nil
}

// --batch escapes backslashes, including the literal \_ privilege pattern.
// Request raw SHOW GRANTS text rather than guessing/unescaping SQL fragments.
// Both streams are bounded and authentication hashes stay inside this function.
func mariaDBImportGrantsQuery(ctx context.Context, i core.MariaDBInstance, account string) (string, error) {
	cmd, e := mariaDBManagementCommand(ctx, i, "SHOW GRANTS FOR "+account+";", true)
	if e != nil {
		return "", errors.New("无法核对 MariaDB 导入授权；数据库未改变")
	}
	out, e := runMariaDBManagementCommand(cmd, 16384)
	if e != nil {
		return "", errors.New("无法核对 MariaDB 导入授权；数据库未改变")
	}
	return out, nil
}

func ensureMariaDBImportGrants(ctx context.Context, i core.MariaDBInstance, m mariaDBDatabaseManifest) error {
	d := m.Database
	// These queries also reject grants inherited from a second host or any role.
	hosts, e := mariaDBSQL(ctx, i, "SELECT Host FROM mysql.global_priv WHERE User='"+d.Username+"' ORDER BY Host;")
	if e != nil || hosts != "127.0.0.1\nlocalhost" {
		return errors.New("MariaDB 导入账号归属不符；数据库未改变")
	}
	n, e := mariaDBSQL(ctx, i, "SELECT (SELECT COUNT(*) FROM mysql.roles_mapping WHERE User='"+d.Username+"')+(SELECT COUNT(*) FROM mysql.proxies_priv WHERE User='"+d.Username+"')+(SELECT COUNT(*) FROM mysql.global_priv WHERE User='PUBLIC');")
	if e != nil || n != "0" {
		return errors.New("MariaDB 导入账号存在角色、代理或 PUBLIC 授权，拒绝扩大导入权限；数据库未改变")
	}
	oldHosts := []string{}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		raw, e := mariaDBImportGrantsQuery(ctx, i, "'"+d.Username+"'@'"+host+"'")
		if e != nil {
			return errors.New("无法核对 MariaDB 导入授权；数据库未改变")
		}
		old, e := validateMariaDBImportGrants(raw, d, host)
		if e != nil {
			return e
		}
		if old {
			oldHosts = append(oldHosts, host)
		}
	}
	// Narrow only the exact old grant issued by this panel. Arbitrary grants are
	// refused above rather than silently revoked. Existing SQL data is untouched.
	for _, host := range oldHosts {
		account := "'" + d.Username + "'@'" + host + "'"
		_, e = mariaDBSQL(ctx, i, "REVOKE ALL PRIVILEGES ON `"+d.Name+"`.* FROM "+account+"; GRANT ALL PRIVILEGES ON `"+mariaDBLiteralGrant(d.Name)+"`.* TO "+account+";")
		if e != nil {
			return errors.New("MariaDB 旧授权收窄失败；数据库未改变，请管理员检查授权")
		}
		raw, e := mariaDBImportGrantsQuery(ctx, i, account)
		if e != nil {
			return errors.New("无法核对收窄后的 MariaDB 授权；数据库未改变")
		}
		old, e := validateMariaDBImportGrants(raw, d, host)
		if e != nil {
			return e
		}
		if old {
			return errors.New("MariaDB 授权仍包含通配符；数据库未改变")
		}
	}
	return nil
}

type mariaDBImportClient struct {
	file       *os.File
	executable string
	env        []string
	database   string
	uid, gid   uint32
}

func newMariaDBImportClient(i core.MariaDBInstance, m mariaDBDatabaseManifest) (*mariaDBImportClient, error) {
	if core.ValidateMariaDBInstance(i) != nil || core.ValidateMariaDBDatabase(m.Database) != nil || m.Database.InstanceID != i.ID || m.Database.Username != "mdb_"+m.Database.ID[:20] || len(m.Password) != 64 || !core.ValidID(m.Password[:32]) || !core.ValidID(m.Password[32:]) {
		return nil, errors.New("MariaDB 导入凭据无效")
	}
	u, e := user.Lookup("panel-import")
	if e != nil || u.Username != "panel-import" {
		return nil, errors.New("缺少受限 SQL 导入系统用户")
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || uid == 0 {
		return nil, errors.New("导入 UID 无效")
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil || gid == 0 {
		return nil, errors.New("导入 GID 无效")
	}
	release, ok := runtimecatalog.Find(i.ReleaseID)
	if !ok || release.Family != "mariadb" {
		return nil, errors.New("MariaDB 导入版本无效")
	}
	f, e := newMariaDBImportCredentialFile(m, i.Port, uint32(uid), uint32(gid))
	if e != nil {
		return nil, e
	}
	return &mariaDBImportClient{f, release.Prefix() + "/bin/mariadb", mariadbEnv(release), m.Database.Name, uint32(uid), uint32(gid)}, nil
}
func newMariaDBImportCredentialFile(m mariaDBDatabaseManifest, port int, uid, gid uint32) (*os.File, error) {
	if uid == 0 || gid == 0 || port < 1 || port > 65535 || core.ValidateMariaDBDatabase(m.Database) != nil || m.Database.Username != "mdb_"+m.Database.ID[:20] || len(m.Password) != 64 || !core.ValidID(m.Password[:32]) || !core.ValidID(m.Password[32:]) {
		return nil, errors.New("MariaDB 导入凭据无效")
	}
	fd, e := unix.MemfdCreate("panel-mariadb-import", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "panel-mariadb-import")
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	cfg := fmt.Sprintf("[client]\nuser=%s\npassword=%s\nprotocol=TCP\nhost=127.0.0.1\nport=%d\n", m.Database.Username, m.Password, port)
	if _, e = f.WriteString(cfg); e != nil {
		return nil, e
	}
	if e = f.Chown(int(uid), int(gid)); e != nil {
		return nil, e
	}
	if e = f.Chmod(0400); e != nil {
		return nil, e
	}
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK); e != nil {
		return nil, e
	}
	keep = true
	return f, nil
}
func (c *mariaDBImportClient) command(ctx context.Context, input io.Reader) *exec.Cmd {
	cmd := exec.CommandContext(ctx, c.executable, "--defaults-file=/proc/self/fd/3", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect", "--batch", "--skip-column-names", "--connect-timeout=10", "--default-character-set=utf8mb4", "--database="+c.database)
	cmd.Env = c.env
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{c.file}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.uid, Gid: c.gid, Groups: []uint32{}}, Pdeathsig: syscall.SIGKILL}
	cmd.Stdin = input
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
func (c *mariaDBImportClient) run(ctx context.Context, input io.Reader) error {
	cmd := c.command(ctx, input)
	buf := &boundedBuffer{max: 4096}
	cmd.Stderr = buf
	if e := cmd.Run(); e != nil {
		if ctx.Err() != nil {
			return errors.New("MariaDB SQL 导入超时或中断")
		}
		code := ""
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.HasPrefix(line, "ERROR ") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					if n, e := strconv.Atoi(fields[1]); e == nil {
						code = fmt.Sprintf(" (MariaDB %d)", n)
					}
				}
				break
			}
		}
		return errors.New("MariaDB SQL 导入或认证失败" + code + "；请检查语法、数据库名、DEFINER 和目标库权限")
	}
	return nil
}
