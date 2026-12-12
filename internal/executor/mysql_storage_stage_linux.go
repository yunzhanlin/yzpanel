//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/diskusage"
)

const mysqlStorageStageDirectory = ".yunzhan-mysql"
const mysqlStorageStageReceiptName = "verified-copy.json"

type mysqlStorageStageReceipt struct {
	Format      int                        `json:"format"`
	ServerID    string                     `json:"server_id"`
	JobID       string                     `json:"job_id"`
	Selection   core.MySQLStorageSelection `json:"selection"`
	SourceInode uint64                     `json:"source_inode"`
	TargetInode uint64                     `json:"target_inode"`
	DataInode   uint64                     `json:"data_inode"`
	UID         uint32                     `json:"uid"`
	GID         uint32                     `json:"gid"`
	Content     coldStorageReceipt         `json:"content"`
}

func (receipt mysqlStorageStageReceipt) validFor(server core.DatabaseServer) bool {
	server.Status = "stopped"
	return receipt.Format == 1 && receipt.ServerID == server.ID && core.ValidID(receipt.JobID) &&
		receipt.Selection.ValidFor(server) && receipt.SourceInode != 0 && receipt.TargetInode != 0 &&
		receipt.DataInode != 0 && receipt.UID != 0 && receipt.GID != 0 && receipt.Content.Files > 0 &&
		receipt.Content.Directories > 0 && receipt.Content.Bytes > 0 && wafLogDigestValid(receipt.Content.SHA256)
}

func mysqlStorageStagePath(selection core.MySQLStorageSelection, id string) string {
	return selection.Target + "/" + mysqlStorageStageDirectory + "/" + id
}

func selectedMySQLStorageTarget(preview core.MySQLStorageMigrationPreview, selection core.MySQLStorageSelection) error {
	if preview.ReleaseID != selection.ReleaseID || preview.SourceBinding != selection.SourceBinding {
		return errors.New("MySQL 原数据挂载已变化，请重新预检")
	}
	for _, target := range preview.Targets {
		if target.MountPoint != selection.Target || target.BindingSHA != selection.TargetBinding {
			continue
		}
		free, err := strconv.ParseUint(target.AvailableBytes, 10, 64)
		required, requiredErr := strconv.ParseUint(preview.RequiredBytes, 10, 64)
		if err != nil || requiredErr != nil || free < required {
			return errors.New("MySQL 目标挂载的可用空间不足")
		}
		return nil
	}
	return errors.New("MySQL 目标挂载已变化，请重新预检")
}

func openMySQLStageVolume(inventory diskusage.Inventory, path, binding string, uid, gid uint32) (*os.File, uint64, error) {
	mount, ok := mysqlStorageMount(inventory, path)
	if !ok || mount.BindingSHA != binding {
		return nil, 0, errors.New("MySQL 迁移的挂载身份已变化")
	}
	host, err := os.OpenRoot("/proc/1/root")
	if err != nil {
		return nil, 0, err
	}
	defer host.Close()
	hostFile, err := openRootPathNoLinks(host, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, 0, err
	}
	defer hostFile.Close()
	identity, err := mysqlStorageIdentity(hostFile, mount, uid, gid)
	if err != nil {
		return nil, 0, err
	}
	local, err := coreRecoveryOpenDirectory(path)
	if err != nil {
		return nil, 0, err
	}
	actual, err := coldStorageStat(local)
	if err != nil || actual.Ino != identity.Ino || unix.Major(actual.Dev) != identity.Dev_major ||
		unix.Minor(actual.Dev) != identity.Dev_minor || actual.Uid != uid || actual.Gid != gid {
		local.Close()
		return nil, 0, errors.New("MySQL 工作进程内的目录与主机挂载不一致")
	}
	return local, identity.Ino, nil
}

func openMySQLStageDirectory(target *os.File, job string) (*os.File, bool, error) {
	if err := unix.Mkdirat(int(target.Fd()), mysqlStorageStageDirectory, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, false, err
	}
	root, err := coldStorageOpen(target, mysqlStorageStageDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	meta, err := coldStorageStat(root)
	if err != nil || meta.Uid != 0 || meta.Gid != 0 || meta.Mode != unix.S_IFDIR|0700 {
		return nil, false, errors.New("目标盘的 MySQL 迁移目录不是 Root 私有目录")
	}
	if err := target.Sync(); err != nil {
		return nil, false, err
	}
	creation := unix.Mkdirat(int(root.Fd()), job, 0700)
	if creation != nil && !errors.Is(creation, unix.EEXIST) {
		return nil, false, creation
	}
	if err := root.Sync(); err != nil {
		return nil, false, err
	}
	dir, err := openPrivateBackupChild(root, job)
	return dir, creation == nil, err
}

// This worker is called only with exclusive database-job admission. It writes
// under the verified destination mount and never changes the instance service,
// original data, configuration or active mount. A partial stage is retained.
func stageMySQLStorageCopy(ctx context.Context, server core.DatabaseServer, id string, selection core.MySQLStorageSelection) (mysqlStorageStageReceipt, error) {
	var empty mysqlStorageStageReceipt
	if !core.ValidID(id) || !selection.ValidFor(server) || os.Geteuid() != 0 {
		return empty, errors.New("MySQL 迁移任务或目标无效")
	}
	preview, err := observeMySQLStorageMigration(ctx, server)
	if err != nil {
		return empty, err
	}
	if err := selectedMySQLStorageTarget(preview, selection); err != nil {
		return empty, err
	}
	uid, gid, err := mysqlStorageAccount(server.ID)
	if err != nil {
		return empty, err
	}
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return empty, err
	}
	source, sourceInode, err := openMySQLStageVolume(inventory, preview.Source, selection.SourceBinding, uid, gid)
	if err != nil {
		return empty, err
	}
	defer source.Close()
	target, targetInode, err := openMySQLStageVolume(inventory, selection.Target, selection.TargetBinding, 0, 0)
	if err != nil {
		return empty, err
	}
	defer target.Close()
	stage, newStage, err := openMySQLStageDirectory(target, id)
	if err != nil {
		return empty, err
	}
	defer stage.Close()
	if !newStage {
		return readMySQLStageReceipt(ctx, stage, server, id, selection, sourceInode, targetInode, uid, gid)
	}
	if err := unix.Mkdirat(int(stage.Fd()), "data", 0700); err != nil {
		return empty, err
	}
	data, err := coldStorageOpen(stage, "data", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return empty, err
	}
	defer data.Close()
	content, err := copyStoppedMySQLStorage(ctx, source, data, uid, gid)
	if err != nil {
		return empty, err
	}
	if err := stage.Sync(); err != nil {
		return empty, err
	}
	meta, err := coldStorageStat(data)
	if err != nil {
		return empty, err
	}
	current, err := mysqlMigrationHostMounts()
	if err != nil || current.BindingSHA != inventory.BindingSHA || verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(server.ID)) != nil {
		return empty, errors.New("MySQL 原实例停机状态或挂载在复制期间变化")
	}
	receipt := mysqlStorageStageReceipt{Format: 1, ServerID: server.ID, JobID: id, Selection: selection,
		SourceInode: sourceInode, TargetInode: targetInode, DataInode: meta.Ino, UID: uid, GID: gid, Content: content}
	if err := writeMySQLStorageJSON(stage, mysqlStorageStageReceiptName, receipt, true); err != nil {
		return empty, err
	}
	return receipt, nil
}

func readMySQLStageReceipt(ctx context.Context, stage *os.File, server core.DatabaseServer, id string,
	selection core.MySQLStorageSelection, sourceInode, targetInode uint64, uid, gid uint32) (mysqlStorageStageReceipt, error) {
	var receipt, empty mysqlStorageStageReceipt
	if err := readPrivateMySQLJSONAt(stage, mysqlStorageStageReceiptName, 8192, &receipt); err != nil ||
		!receipt.validFor(server) || receipt.JobID != id || receipt.Selection != selection ||
		receipt.SourceInode != sourceInode || receipt.TargetInode != targetInode || receipt.UID != uid || receipt.GID != gid {
		return empty, errors.New("原迁移副本缺少同任务的完整回执，已保留副本供核查")
	}
	data, err := coldStorageOpen(stage, "data", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return empty, err
	}
	defer data.Close()
	actual, err := coldStorageStat(data)
	if err != nil || actual.Ino != receipt.DataInode {
		return empty, errors.New("原迁移副本目录身份已变化")
	}
	tree, err := inspectColdStorage(ctx, data, nil, mysqlColdStoragePolicy(uid, gid))
	if err != nil || tree != receipt.Content {
		return empty, errors.New("原迁移副本内容已变化，未重复写入")
	}
	return receipt, nil
}
