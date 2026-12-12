//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type rabbitMQColdCopyResult = coldStorageReceipt

var errRabbitMQCopyType = errColdStorageType

// The caller must hold exclusive Docker mutation authority and keeps the new
// volume detached until the verified copy receipt is durable.
func copyRabbitMQColdVolume(ctx context.Context, source, destination *os.File) (rabbitMQColdCopyResult, error) {
	if destination == nil {
		return rabbitMQColdCopyResult{}, errors.New("RabbitMQ 冷拷贝缺少新数据卷")
	}
	return inspectColdStorage(ctx, source, destination, rabbitMQColdCopyPolicy)
}

func rabbitMQColdCopyPolicy(metadata unix.Stat_t, isVolumeRoot bool) (unix.Stat_t, error) {
	if rabbitMQLegacyVolumeRootMode(metadata, isVolumeRoot) {
		metadata.Mode = unix.S_IFDIR | 0700
	} else if metadata.Mode&07002 != 0 {
		return metadata, fmt.Errorf("%w (mode %04o)", errColdStorageType, metadata.Mode&07777)
	}
	return metadata, nil
}

// The pinned 4.1.4 Alpine image seeds an empty Compose volume with this
// owning account and sticky mode. This exception applies only to the stopped
// volume root pinned under Docker's protected storage, never to a child.
func rabbitMQLegacyVolumeRootMode(metadata unix.Stat_t, isVolumeRoot bool) bool {
	return isVolumeRoot && metadata.Mode == unix.S_IFDIR|01777 && metadata.Uid == 100 && metadata.Gid == 101
}
