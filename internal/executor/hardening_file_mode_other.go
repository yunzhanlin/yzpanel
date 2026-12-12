//go:build !linux

package executor

import (
	"errors"
	"os"
)

func RunHardeningFileProtection(string, *os.File) error {
	return errors.New("关键文件写保护仅支持 Linux 主机")
}

func RunHardeningFileModeRepair(string, *os.File) error {
	return errors.New("系统文件权限修复仅支持 Linux 主机")
}
