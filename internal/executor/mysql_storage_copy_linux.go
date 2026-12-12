//go:build linux

package executor

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// The source and staging directory are pinned by the migration worker. The
// staging directory must be new, on a distinct filesystem and inaccessible
// to the MySQL account through its root-private parent.
func copyStoppedMySQLStorage(ctx context.Context, source, stage *os.File, uid, gid uint32) (coldStorageReceipt, error) {
	var empty coldStorageReceipt
	if source == nil || stage == nil || uid == 0 || gid == 0 {
		return empty, errors.New("MySQL 冷拷贝的目录或服务账户无效")
	}
	from, err := coldStorageStat(source)
	if err != nil {
		return empty, err
	}
	to, err := coldStorageStat(stage)
	if err != nil {
		return empty, err
	}
	if from.Dev == to.Dev || to.Uid != 0 || to.Gid != 0 || to.Mode != unix.S_IFDIR|0700 {
		return empty, errors.New("MySQL 冷拷贝需要独立文件系统上的全新 Root 私有目录")
	}
	policy := mysqlColdStoragePolicy(uid, gid)
	copied, err := inspectColdStorage(ctx, source, stage, policy)
	if err != nil {
		return empty, err
	}
	verified, err := inspectColdStorage(ctx, stage, nil, policy)
	if err != nil {
		return empty, err
	}
	if copied != verified || verified.Files == 0 {
		return empty, errors.New("MySQL 冷拷贝的目录清单、内容或权限无法核对")
	}
	return verified, nil
}

func mysqlColdStoragePolicy(uid, gid uint32) coldStoragePolicy {
	return func(metadata unix.Stat_t, _ bool) (unix.Stat_t, error) {
		if metadata.Uid != uid || metadata.Gid != gid || metadata.Mode&07022 != 0 {
			return metadata, errors.New("MySQL 数据目录内含其他账户或不安全的权限")
		}
		return metadata, nil
	}
}
