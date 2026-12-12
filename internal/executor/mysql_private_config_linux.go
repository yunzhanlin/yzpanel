//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func openManagedMySQLConfig(id string) (*os.File, error) {
	root, err := openMariaDBCredentialRoot(mysqlRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openMariaDBCredentialChild(root, id, false)
}

// MariaDB and MySQL share the same root-owned, non-writable ancestor contract.
// A service-readable instance directory is permitted; private leaves are not.
func openMySQLDatabaseConfigAt(root *os.File, server string) (*os.File, error) {
	if root == nil || !core.ValidID(server) {
		return nil, errors.New("MySQL 实例标识无效")
	}
	cfg, e := openMariaDBCredentialChild(root, server, false)
	if e != nil {
		return nil, e
	}
	defer cfg.Close()
	return openMariaDBCredentialChild(cfg, "databases", true)
}

func openMySQLAccountConfigAt(root *os.File, server, id string) (*os.File, error) {
	if root == nil || !core.ValidID(server) || !core.ValidID(id) {
		return nil, errors.New("MySQL 账号标识无效")
	}
	cfg, e := openMariaDBCredentialChild(root, server, false)
	if e != nil {
		return nil, e
	}
	defer cfg.Close()
	accounts, e := openMariaDBCredentialChild(cfg, "accounts", true)
	if e != nil {
		return nil, e
	}
	defer accounts.Close()
	return openMariaDBCredentialChild(accounts, id, true)
}

func readPrivateMySQLJSONAt(dir *os.File, name string, limit int64, value any) error {
	if dir == nil {
		return errors.New("MySQL 私有清单目录无效")
	}
	f, e := openPrivateBackupFile(dir, name)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if st.Size() < 1 || st.Size() > limit {
		return errors.New("MySQL 私有清单大小无效")
	}
	dec := json.NewDecoder(io.LimitReader(f, limit+1))
	dec.DisallowUnknownFields()
	if e = dec.Decode(value); e != nil {
		return errors.New("MySQL 私有清单格式无效")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return errors.New("MySQL 私有清单包含额外数据")
	}
	return nil
}

func readOwnedDatabaseAt(root *os.File, server, id string) (core.Database, error) {
	var d core.Database
	if !core.ValidID(id) {
		return d, errors.New("MySQL 数据库标识无效")
	}
	dir, e := openMySQLDatabaseConfigAt(root, server)
	if e != nil {
		return d, e
	}
	defer dir.Close()
	if e = readPrivateMySQLJSONAt(dir, id+".json", 32768, &d); e != nil {
		return d, e
	}
	if d.ID != id || d.ServerID != server || !core.ValidDatabaseName(d.Name) || d.Username != "db_"+id[:20] || d.Revision < 0 || d.LastJobID != "" && !core.ValidID(d.LastJobID) {
		return d, errors.New("数据库归属不匹配")
	}
	return d, nil
}

func validMySQLCredential(c mysqlCredential, username string) bool {
	return c.Username == username && len(c.Password) == 64 && core.ValidID(c.Password[:32]) && core.ValidID(c.Password[32:])
}

func readMySQLCredentialAt(dir *os.File, name, username string) (mysqlCredential, error) {
	var c mysqlCredential
	if e := readPrivateMySQLJSONAt(dir, name, 4096, &c); e != nil {
		return c, e
	}
	if !validMySQLCredential(c, username) {
		return c, errors.New("数据库私有凭据无效")
	}
	return c, nil
}

func validMySQLCredentialFilename(name, username string) bool {
	if name == "root.json" {
		return username == "root"
	}
	if strings.HasSuffix(name, ".credential.json") {
		id := strings.TrimSuffix(name, ".credential.json")
		return core.ValidID(id) && username == "db_"+id[:20]
	}
	return validAccountCredentialRef(name) && strings.HasPrefix(username, "app_") && len(username) == 24 && core.ValidID(strings.TrimPrefix(username, "app_")+strings.Repeat("0", 12))
}

func ensureMySQLCredentialAt(dir *os.File, name, username string) (mysqlCredential, error) {
	if dir == nil || !validMySQLCredentialFilename(name, username) {
		return mysqlCredential{}, errors.New("MySQL 凭据文件身份无效")
	}
	st, e := dir.Stat()
	if e != nil {
		return mysqlCredential{}, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !st.IsDir() || st.Mode().Perm()&0022 != 0 || name != "root.json" && st.Mode().Perm()&0077 != 0 {
		return mysqlCredential{}, errors.New("MySQL 凭据目录归属或权限异常")
	}
	c, e := readMySQLCredentialAt(dir, name, username)
	if e == nil || !errors.Is(e, os.ErrNotExist) {
		return c, e
	}
	c = mysqlCredential{Username: username, Password: core.ID() + core.ID()}
	raw, e := json.Marshal(c)
	if e != nil {
		return mysqlCredential{}, e
	}
	// Publish only a new credential through the held parent descriptor. Never
	// overwrite a pre-existing identity, link or another concurrent creator.
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return mysqlCredential{}, e
	}
	f := os.NewFile(uintptr(fd), name)
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = dir.Sync()
	}
	if e != nil {
		// Leave any interrupted private record for inspection; a retry refuses it.
		return mysqlCredential{}, e
	}
	return c, nil
}

func ensurePrivateMySQLCredential(path, username string) (mysqlCredential, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(path, mysqlRoot+"/") {
		return mysqlCredential{}, errors.New("MySQL 凭据路径无效")
	}
	dir, e := openMariaDBCredentialRoot(filepath.Dir(path))
	if e != nil {
		return mysqlCredential{}, e
	}
	defer dir.Close()
	if filepath.Base(path) != "root.json" {
		st, e := dir.Stat()
		if e != nil {
			return mysqlCredential{}, e
		}
		if e = privateBackupEntry(st, true); e != nil {
			return mysqlCredential{}, e
		}
	}
	return ensureMySQLCredentialAt(dir, filepath.Base(path), username)
}

// Unescaped database identifiers are literal only while partial_revokes is ON.
// Refuse an unexpected server configuration before issuing grants or resets;
// changing it here would also reinterpret unrelated administrators' grants.
func requireMySQLLiteralGrants(ctx context.Context, s core.DatabaseServer) error {
	if !core.ValidDatabaseServer(s) {
		return errors.New("无效 MySQL 实例")
	}
	partial, e := mysqlQuery(ctx, s, "SELECT @@partial_revokes;\n")
	if e != nil {
		return e
	}
	if partial != "1" {
		return errors.New("实例未启用数据库授权字面范围保护；数据库未改变")
	}
	return nil
}
