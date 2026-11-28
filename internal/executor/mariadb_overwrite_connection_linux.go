//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

// MariaDB connection ids belong to one server process. A restarted server has
// no old SQL connection; never kill a coincident id on the replacement process.
func mariaDBOverwriteServerProcess(ctx context.Context, i core.MariaDBInstance) (string, error) {
	if core.ValidateMariaDBInstance(i) != nil {
		return "", errors.New("MariaDB 实例无效")
	}
	out, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", mariadbUnit(i.ID), "--property=MainPID", "--value").Output()
	if e != nil || len(out) > 32 {
		return "", errors.New("无法核对 MariaDB 服务进程")
	}
	pid, e := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
	if e != nil || pid == 0 {
		return "", errors.New("MariaDB 服务未运行，保留恢复记录")
	}
	base := "/proc/" + strconv.FormatUint(pid, 10)
	r, ok := runtimecatalog.Find(i.ReleaseID)
	if !ok {
		return "", errors.New("MariaDB 版本无效")
	}
	exe, e := os.Readlink(base + "/exe")
	if e != nil || filepath.Clean(exe) != r.Prefix()+"/bin/mariadbd" {
		return "", errors.New("MariaDB 服务进程与精确版本不符")
	}
	raw, e := os.ReadFile(base + "/stat")
	if e != nil || len(raw) > 8192 {
		return "", errors.New("MariaDB 进程标识不可核对")
	}
	// comm can contain spaces or parentheses. Field 22 follows the final ')'.
	end := strings.LastIndex(string(raw), ")")
	if end < 0 {
		return "", errors.New("MariaDB 进程标识格式无效")
	}
	fields := strings.Fields(string(raw)[end+1:])
	if len(fields) < 20 {
		return "", errors.New("MariaDB 进程标识不完整")
	}
	start, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || start == 0 {
		return "", errors.New("MariaDB 进程启动标识无效")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || len(strings.TrimSpace(string(boot))) != 36 {
		return "", errors.New("MariaDB 启动标识不可核对")
	}
	return strings.TrimSpace(string(boot)) + ":" + strconv.FormatUint(pid, 10) + ":" + strconv.FormatUint(start, 10), nil
}

func startRecordedMariaDBRootSession(ctx context.Context, dirPhase *mariaDBOverwriteJournal) (*mariaDBOverwriteSession, error) {
	before, e := mariaDBOverwriteServerProcess(ctx, dirPhase.Instance)
	if e != nil {
		return nil, e
	}
	session, e := startMariaDBRootOverwriteSession(ctx, dirPhase.Instance)
	if e != nil {
		return nil, e
	}
	after, e := mariaDBOverwriteServerProcess(ctx, dirPhase.Instance)
	if e != nil || after != before {
		session.stop()
		return nil, errors.New("MariaDB 服务在连接认证时已重启，数据替换尚未开始")
	}
	dirPhase.RootConnection, dirPhase.ServerProcess = session.connectionID, before
	return session, nil
}

func killRecordedMariaDBRootSession(ctx context.Context, j mariaDBOverwriteJournal) error {
	if j.RootConnection == 0 {
		return nil
	}
	current, e := mariaDBOverwriteServerProcess(ctx, j.Instance)
	if e != nil {
		return e
	}
	if current != j.ServerProcess {
		return nil
	}
	id := strconv.FormatUint(j.RootConnection, 10)
	raw, e := mariaDBSQL(ctx, j.Instance, "SELECT JSON_ARRAY(USER,COALESCE(DB,'')) FROM information_schema.PROCESSLIST WHERE ID="+id+";")
	if e != nil {
		return e
	}
	if raw == "" {
		return nil
	}
	var owner []string
	if json.Unmarshal([]byte(raw), &owner) != nil || len(owner) != 2 || owner[0] != "root" || owner[1] != "" && owner[1] != j.Database.Name {
		return errors.New("MariaDB 原恢复连接归属不符，拒绝终止其他连接")
	}
	if _, e = mariaDBSQL(ctx, j.Instance, "KILL CONNECTION "+id+";"); e != nil {
		n, check := mariaDBSQL(ctx, j.Instance, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID="+id+";")
		if check != nil || n != "0" {
			return errors.New("MariaDB 原恢复 SQL 连接尚未关闭")
		}
	}
	return nil
}
