package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

const MySQLWholeRestoreProtocol = "mysql.whole_restore.v1"

type DatabaseRestoreRuntime struct {
	Format         int    `json:"format"`
	Protocol       string `json:"protocol"`
	Release        string `json:"release"`
	CoreSHA256     string `json:"core_sha256"`
	ExecutorSHA256 string `json:"executor_sha256"`
}

func ValidDatabaseRestoreRuntime(v *DatabaseRestoreRuntime) bool {
	return v != nil && v.Format == 1 && v.Protocol == MySQLWholeRestoreProtocol && regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`).MatchString(v.Release) && mysqlBackupSHA.MatchString(v.CoreSHA256) && mysqlBackupSHA.MatchString(v.ExecutorSHA256)
}

func matchDatabaseRestoreRuntime(v DatabaseRestoreRuntime, selfSHA string) error {
	if !ValidDatabaseRestoreRuntime(&v) || selfSHA != v.CoreSHA256 {
		return errors.New("面板与执行服务的恢复版本不一致，请完成面板升级后重试")
	}
	return nil
}

func (a *Server) installedDatabaseRestoreRuntime(ctx context.Context) (DatabaseRestoreRuntime, error) {
	var v DatabaseRestoreRuntime
	if a.Executor == nil {
		return v, errors.New("恢复服务暂不可用")
	}
	if e := a.Executor.Call(ctx, "GET", "/v1/databases/restore-capabilities", nil, &v); e != nil {
		return v, errors.New("当前安装尚未就绪，请完成面板升级后恢复数据库")
	}
	return v, verifyRunningDatabaseRestoreRuntime(v)
}

func verifyRunningDatabaseRestoreRuntime(v DatabaseRestoreRuntime) error {
	if !ValidDatabaseRestoreRuntime(&v) || runtime.GOOS != "linux" {
		return errors.New("当前安装尚未就绪，请完成面板升级后恢复数据库")
	}
	self, e := os.Executable()
	if e != nil || filepath.Clean(self) != "/opt/panel/releases/"+v.Release+"/bin/panel" {
		return errors.New("面板与执行服务的恢复版本不一致，请完成面板升级后重试")
	}
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 256<<20 {
		return errors.New("当前面板程序无法核对")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (256<<20)+1))
	if e != nil || n != st.Size() {
		return errors.New("当前面板程序无法完整核对")
	}
	return matchDatabaseRestoreRuntime(v, hex.EncodeToString(h.Sum(nil)))
}

func installedDatabaseRestoreRecoveryRuntime(ctx context.Context, ex *ExecutorClient) (DatabaseRestoreRuntime, error) {
	var c DatabaseRestoreRecoveryCapability
	if ex == nil || ex.Call(ctx, "GET", "/v1/databases/restore-recovery-capabilities", nil, &c) != nil || !ValidDatabaseRestoreRecoveryCapability(c) {
		return DatabaseRestoreRuntime{}, errors.New("当前安装未提供完整恢复控制，请完成面板升级后核对")
	}
	return c.Runtime, verifyRunningDatabaseRestoreRuntime(c.Runtime)
}
