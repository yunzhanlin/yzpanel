//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const mysqlStorageSwitchName = "storage-switch.json"

type mysqlStorageSwitch struct {
	Previous mysqlStorageStageReceipt `json:"previous"`
	Next     mysqlStorageStageReceipt `json:"next"`
}

func readMySQLStorageSwitch(config *os.File, server core.DatabaseServer) (mysqlStorageSwitch, error) {
	var record mysqlStorageSwitch
	if err := readPrivateMySQLJSONAt(config, mysqlStorageSwitchName, 16384, &record); err != nil {
		return record, err
	}
	if !record.Previous.validFor(server) || !record.Next.validFor(server) ||
		record.Previous.JobID == record.Next.JobID || record.Previous.Selection.Target == record.Next.Selection.Target ||
		record.Previous.DataInode != record.Next.SourceInode ||
		record.Previous.UID != record.Next.UID || record.Previous.GID != record.Next.GID {
		return record, errors.New("MySQL 原换盘事务无法核对")
	}
	return record, nil
}

func startMySQLStorageSwitch(ctx context.Context, config *os.File, op core.DatabaseOperation, previous mysqlStorageStageReceipt, add func(string)) error {
	if err := requirePersistentMySQLStorage(ctx, op.StorageMove.Target); err != nil {
		return err
	}
	next, err := stageMySQLStorageCopy(ctx, op.Server, op.JobID, *op.StorageMove)
	if err != nil {
		return err
	}
	record := mysqlStorageSwitch{Previous: previous, Next: next}
	if record.Previous.DataInode != record.Next.SourceInode || record.Previous.UID != record.Next.UID ||
		record.Previous.GID != record.Next.GID || record.Previous.Selection.Target == record.Next.Selection.Target {
		return errors.New("新副本与当前 MySQL 数据盘不匹配")
	}
	if err := writeMySQLStorageJSON(config, mysqlStorageSwitchName, record, true); err != nil {
		return err
	}
	add(fmt.Sprintf("新数据盘独立副本已核对，%d 个文件，%d 字节", next.Content.Files, next.Content.Bytes))
	return resumeMySQLStorageSwitch(ctx, config, op, record, add)
}

func resumeMySQLStorageSwitch(ctx context.Context, config *os.File, op core.DatabaseOperation, record mysqlStorageSwitch, add func(string)) error {
	if op.StorageMove == nil || record.Next.JobID != op.JobID || record.Next.Selection != *op.StorageMove {
		return errors.New("请先从任务中心恢复原 MySQL 换盘任务")
	}
	binding, err := readMySQLStorageBinding(config, op.Server)
	oldActive := binding.Phase == "active" && binding.Receipt == record.Previous
	newPending := binding.Phase == "pending" && binding.Receipt == record.Next
	newActive := binding.Phase == "active" && binding.Receipt == record.Next
	if err != nil || !oldActive && !newPending && !newActive {
		return errors.New("MySQL 生效盘与原换盘任务不一致")
	}
	unit := mysqlUnit(op.Server.ID)
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, unit); err != nil {
		return err
	}
	if err := requirePersistentMySQLStorage(ctx, record.Next.Selection.Target); err != nil {
		return err
	}
	if err := verifyPreviousMySQLStorageCopy(ctx, record); err != nil {
		return err
	}
	oldFiles, err := mysqlStorageUnitFiles(ctx, record.Previous)
	if err != nil {
		return err
	}
	nextFiles, err := mysqlStorageUnitFiles(ctx, record.Next)
	if err != nil {
		return err
	}
	if oldFiles.unit != nextFiles.unit || oldFiles.dropDir != nextFiles.dropDir {
		return errors.New("MySQL 数据盘启动依赖与原实例不符")
	}
	root, err := openMariaDBCredentialRoot(mysqlStorageUnitRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	drop, err := openMariaDBCredentialChild(root, nextFiles.dropDir, false)
	if err != nil {
		return err
	}
	defer drop.Close()
	if _, err := readMySQLSwitchUnit(root, nextFiles.unit, oldFiles.mount, nextFiles.mount); err != nil {
		return err
	}
	if _, err := readMySQLSwitchUnit(drop, mysqlStorageDropIn, oldFiles.dropIn, nextFiles.dropIn); err != nil {
		return err
	}

	// Publish the existing pending format before changing the mount. Previous
	// panel releases also refuse to start an instance with this binding.
	if oldActive {
		pending := mysqlStorageBinding{Phase: "pending", Receipt: record.Next}
		if err := writeMySQLStorageJSON(config, mysqlStorageBindingName, pending, false); err != nil {
			return err
		}
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, unit); err != nil {
		return err
	}
	if err := detachPreviousMySQLStorage(ctx, op.Server.ID, oldFiles.unit, record); err != nil {
		return err
	}
	if err := replaceMySQLSwitchUnit(root, nextFiles.unit, oldFiles.mount, nextFiles.mount); err != nil {
		return err
	}
	if err := replaceMySQLSwitchUnit(drop, mysqlStorageDropIn, oldFiles.dropIn, nextFiles.dropIn); err != nil {
		return err
	}
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return err
	}
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "start", "--", nextFiles.unit); err != nil {
		return err
	}
	if err := verifyMySQLStorageDependencies(ctx, op.Server.ID, nextFiles); err != nil {
		return err
	}
	live, err := observeBoundMySQLStorage(record.Next)
	if err != nil {
		return err
	}
	defer live.Close()
	tree, err := inspectColdStorage(ctx, live, nil, mysqlColdStoragePolicy(record.Next.UID, record.Next.GID))
	if err != nil || tree != record.Next.Content {
		return errors.New("新数据盘与独立副本回执不符")
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, unit); err != nil {
		return err
	}
	if err := writeMySQLStorageBinding(config, mysqlStorageBinding{Phase: "active", Receipt: record.Next}); err != nil {
		return err
	}
	if current, err := readMySQLStorageSwitch(config, op.Server); err != nil || current != record {
		return errors.New("实际换盘回执已变化，实例保持停机")
	}
	if err := unix.Unlinkat(int(config.Fd()), mysqlStorageSwitchName, 0); err != nil {
		return err
	}
	if err := config.Sync(); err != nil {
		return err
	}
	add("新数据盘和持久挂载已核对，上一数据盘及更早的副本保留")
	return nil
}

func verifyPreviousMySQLStorageCopy(ctx context.Context, record mysqlStorageSwitch) error {
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return err
	}
	previous := record.Previous
	physical := previous.Selection.Target
	mount, found := mysqlStorageMount(inventory, physical)
	if !found || mount.Point != physical || mount.Root != "/" || mount.ReadOnly ||
		mount.Filesystem != "ext4" && mount.Filesystem != "xfs" || mysqlMigrationHasChildMount(inventory, physical) {
		return errors.New("上一 MySQL 数据盘已卸载或身份变化")
	}
	root, inode, err := openMySQLStageVolume(inventory, physical, mount.BindingSHA, 0, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	if inode != previous.TargetInode {
		return errors.New("上一 MySQL 数据盘根目录已变化")
	}
	parent, err := coldStorageOpen(root, mysqlStorageStageDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer parent.Close()
	parentMeta, err := coldStorageStat(parent)
	if err != nil || parentMeta.Mode != unix.S_IFDIR|0700 || parentMeta.Uid != 0 || parentMeta.Gid != 0 {
		return errors.New("上一 MySQL 数据盘私有目录权限已变化")
	}
	stage, err := openPrivateBackupChild(parent, previous.JobID)
	if err != nil {
		return err
	}
	defer stage.Close()
	var receipt mysqlStorageStageReceipt
	if err := readPrivateMySQLJSONAt(stage, mysqlStorageStageReceiptName, 8192, &receipt); err != nil || receipt != previous {
		return errors.New("上一 MySQL 数据盘缺少原始私有回执")
	}
	data, err := coldStorageOpen(stage, "data", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer data.Close()
	meta, err := coldStorageStat(data)
	if err != nil || meta.Ino != previous.DataInode {
		return errors.New("上一 MySQL 数据目录身份已变化")
	}
	tree, err := inspectColdStorage(ctx, data, nil, mysqlColdStoragePolicy(previous.UID, previous.GID))
	if err != nil || tree != record.Next.Content {
		return errors.New("上一数据盘已变化，新副本不能接管原实例")
	}
	return nil
}

func detachPreviousMySQLStorage(ctx context.Context, id, mountUnit string, record mysqlStorageSwitch) error {
	where := mysqlDir(id) + "/data"
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return err
	}
	mount, ok := mysqlStorageMount(inventory, where)
	if !ok || mysqlMigrationHasChildMount(inventory, where) {
		return errors.New("当前 MySQL 挂载边界无法核对")
	}
	if mount.Point != where {
		return nil
	}
	if file, err := observeBoundMySQLStorage(record.Next); err == nil {
		file.Close()
		return nil
	}
	previous, err := observeBoundMySQLStorage(record.Previous)
	if err != nil {
		return err
	}
	previous.Close()
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", mountUnit); err != nil {
		return err
	}
	inventory, err = mysqlMigrationHostMounts()
	mount, ok = mysqlStorageMount(inventory, where)
	if err != nil || !ok || mount.Point == where || mysqlMigrationHasChildMount(inventory, where) {
		return errors.New("无法确认上一数据盘的绑定已释放")
	}
	return nil
}

func readMySQLSwitchUnit(dir *os.File, filename string, old, next []byte) (alreadyNext bool, err error) {
	f, err := coldStorageOpen(dir, filename, unix.O_RDONLY, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := coldStorageStat(f)
	if err != nil || info.Mode != unix.S_IFREG|0644 || info.Uid != 0 || info.Gid != 0 || info.Nlink != 1 {
		return false, errors.New("原 MySQL 挂载单元的文件身份无法核对")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max(len(old), len(next))+1)))
	if err != nil || !bytes.Equal(raw, old) && !bytes.Equal(raw, next) {
		return false, errors.New("MySQL 挂载单元不属于当前切换的原盘或新盘")
	}
	return bytes.Equal(raw, next), nil
}

func replaceMySQLSwitchUnit(dir *os.File, filename string, old, next []byte) error {
	if alreadyNext, err := readMySQLSwitchUnit(dir, filename, old, next); err != nil || alreadyNext {
		return err
	}
	stage := ".mysql-switch-" + core.ID()
	if err := publishMySQLStorageUnit(dir, stage, next); err != nil {
		return err
	}
	fd := int(dir.Fd())
	defer unix.Unlinkat(fd, stage, 0)
	if alreadyNext, err := readMySQLSwitchUnit(dir, filename, old, next); err != nil || alreadyNext {
		return err
	}
	if err := unix.Renameat(fd, stage, fd, filename); err != nil {
		return err
	}
	return dir.Sync()
}
