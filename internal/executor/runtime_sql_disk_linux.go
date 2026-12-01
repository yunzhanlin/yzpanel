//go:build linux

package executor

import (
	"errors"
	"fmt"
	"io/fs"
	"local/panel/internal/runtimecatalog"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const sqlInstallDiskReserve = 1 << 30

func isSQLRuntime(r runtimecatalog.Release) bool {
	return r.Family == "mysql" || r.Family == "mariadb"
}

func sqlInstallFilesystem(path string) (unix.Statfs_t, error) {
	var disk unix.Statfs_t
	if err := unix.Statfs(path, &disk); err != nil {
		return disk, fmt.Errorf("无法读取数据库安装目录可用空间 %s: %w", path, err)
	}
	if disk.Frsize <= 0 {
		return disk, fmt.Errorf("数据库安装目录的文件系统块大小无效: %s", path)
	}
	return disk, nil
}

// The kernel reports available space in fragment-size units and excludes blocks
// reserved to the superuser. A root installer must leave those blocks alone.
func sqlInstallBlocks(bytes, blockSize uint64) uint64 {
	if bytes == 0 {
		return 0
	}
	return (bytes-1)/blockSize + 1
}

func checkSQLInstallBlocks(path, phase string, disk unix.Statfs_t, blocks uint64) error {
	unit := uint64(disk.Frsize)
	reserve := sqlInstallBlocks(sqlInstallDiskReserve, unit)
	if disk.Bavail < reserve || blocks > disk.Bavail-reserve {
		return fmt.Errorf("%s空间不足（%s）：预计写入 %d 字节，当前可用 %d 字节，需额外保留 1 GiB；请扩容后重试",
			phase, path, blocks*unit, disk.Bavail*unit)
	}
	return nil
}

func checkSQLInstallSpace(path, phase string, bytes uint64) error {
	disk, err := sqlInstallFilesystem(path)
	if err != nil {
		return err
	}
	return checkSQLInstallBlocks(path, phase, disk, sqlInstallBlocks(bytes, uint64(disk.Frsize)))
}

func checkSQLPromotionSpace(stage, parent string) error {
	disk, err := sqlInstallFilesystem(parent)
	if err != nil {
		return err
	}
	// Promotion creates an independent file for each staged hard link. The
	// stage and archive remain in place, and may be on another filesystem.
	blocks, err := sqlPromotionBlocks(stage, uint64(disk.Frsize))
	if err != nil {
		return err
	}
	return checkSQLInstallBlocks(parent, "复制数据库正式安装文件", disk, blocks)
}

func sqlPromotionBlocks(stage string, unit uint64) (uint64, error) {
	// Atomic publication temporarily needs both the copied and new manifest.
	blocks := uint64(1)
	err := filepath.WalkDir(stage, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case entry.IsDir():
			blocks++
		case entry.Type().IsRegular():
			info, err := entry.Info()
			if err != nil {
				return err
			}
			blocks += sqlInstallBlocks(uint64(info.Size()), unit)
		default:
			return errors.New("数据库暂存包含非普通文件，无法计算正式安装空间")
		}
		return nil
	})
	return blocks, err
}
