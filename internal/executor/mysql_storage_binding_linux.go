//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

const mysqlStorageBindingName = "storage-binding.json"

type mysqlStorageBinding struct {
	Phase   string                   `json:"phase"`
	Receipt mysqlStorageStageReceipt `json:"receipt"`
}

func readMySQLStorageBinding(cfg *os.File, server core.DatabaseServer) (mysqlStorageBinding, error) {
	var binding mysqlStorageBinding
	if err := readPrivateMySQLJSONAt(cfg, mysqlStorageBindingName, 8192, &binding); err != nil {
		return binding, err
	}
	if (binding.Phase != "pending" && binding.Phase != "active") || !binding.Receipt.validFor(server) {
		return binding, errors.New("MySQL 数据目录迁移回执无效")
	}
	return binding, nil
}

func writeMySQLStorageBinding(cfg *os.File, binding mysqlStorageBinding) error {
	return writeMySQLStorageJSON(cfg, mysqlStorageBindingName, binding, binding.Phase == "pending")
}

func writeMySQLStorageJSON(cfg *os.File, leaf string, value any, exclusive bool) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(int(cfg.Fd())), ".storage-binding-")
	if err != nil {
		return err
	}
	name := filepath.Base(f.Name())
	fd := int(cfg.Fd())
	defer unix.Unlinkat(fd, name, 0)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	flags := uint(0)
	if exclusive {
		flags = unix.RENAME_NOREPLACE
	}
	if err := unix.Renameat2(fd, name, fd, leaf, flags); err != nil {
		return err
	}
	return cfg.Sync()
}

// Verify the actual live bind in the host mount namespace and the directory
// seen by the service. Mount IDs may change at reboot, but the unique private
// stage path and filesystem inode must still agree with the durable receipt.
func observeBoundMySQLStorage(receipt mysqlStorageStageReceipt) (*os.File, error) {
	target := receipt.Selection.Target
	where := mysqlDir(receipt.ServerID) + "/data"
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return nil, err
	}
	volume, volumeOK := mysqlStorageMount(inventory, target)
	bound, boundOK := mysqlStorageMount(inventory, where)
	if !volumeOK || !boundOK || volume.Point != target || volume.Root != "/" || volume.ReadOnly ||
		volume.Filesystem != "ext4" && volume.Filesystem != "xfs" || bound.Point != where || bound.ReadOnly ||
		bound.Major != volume.Major || bound.Minor != volume.Minor ||
		bound.Root != "/"+mysqlStorageStageDirectory+"/"+receipt.JobID+"/data" ||
		(mysqlMigrationHasChildMount(inventory, where) || mysqlMigrationHasChildMount(inventory, target)) {
		return nil, errors.New("MySQL 迁移盘或实际数据目录挂载缺失")
	}
	disk, inode, err := openMySQLStageVolume(inventory, target, volume.BindingSHA, 0, 0)
	if err != nil {
		return nil, err
	}
	defer disk.Close()
	if inode != receipt.TargetInode {
		return nil, errors.New("MySQL 迁移盘根目录身份已变化")
	}
	stage, err := coldStorageOpen(disk, mysqlStorageStageDirectory, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer stage.Close()
	meta, err := coldStorageStat(stage)
	if err != nil || meta.Uid != 0 || meta.Gid != 0 || meta.Mode != unix.S_IFDIR|0700 {
		return nil, errors.New("MySQL 迁移盘私有目录权限已变化")
	}
	job, err := openPrivateBackupChild(stage, receipt.JobID)
	if err != nil {
		return nil, err
	}
	defer job.Close()
	data, err := coldStorageOpen(job, "data", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer data.Close()
	root, activeInode, err := openMySQLStageVolume(inventory, where, bound.BindingSHA, receipt.UID, receipt.GID)
	if err != nil {
		return nil, err
	}
	staged, statErr := coldStorageStat(data)
	live, liveErr := coldStorageStat(root)
	if statErr != nil || liveErr != nil || activeInode != receipt.DataInode ||
		live.Dev != staged.Dev || live.Ino != staged.Ino {
		root.Close()
		return nil, errors.New("MySQL 数据目录未指向核对通过的迁移副本")
	}
	return root, nil
}

func mysqlStorageBindingForServer(server core.DatabaseServer) (mysqlStorageBinding, error) {
	cfg, err := openManagedMySQLConfig(server.ID)
	if err != nil {
		return mysqlStorageBinding{}, err
	}
	defer cfg.Close()
	if _, err := readMySQLStorageSwitch(cfg, server); !errors.Is(err, os.ErrNotExist) {
		return mysqlStorageBinding{}, errors.New("MySQL 数据盘切换等待原任务完成，实例保持停机")
	}
	binding, err := readMySQLStorageBinding(cfg, server)
	if errors.Is(err, os.ErrNotExist) {
		return mysqlStorageBinding{}, nil
	}
	if err == nil && binding.Phase != "active" {
		err = errors.New("MySQL 数据目录切换尚未结案，实例保持停机")
	}
	return binding, err
}

func verifyMySQLStorageBinding(server core.DatabaseServer, systemdWillAttach bool) error {
	binding, err := mysqlStorageBindingForServer(server)
	if err != nil || binding.Phase == "" || systemdWillAttach {
		return err
	}
	file, err := observeBoundMySQLStorage(binding.Receipt)
	if err == nil {
		file.Close()
	}
	return err
}

type mysqlStorageMountFiles struct {
	unit    string
	mount   []byte
	dropDir string
	dropIn  []byte
}

const mysqlStorageUnitRoot = "/etc/systemd/system"
const mysqlStorageDropIn = "60-yunzhan-mysql-storage.conf"

func mysqlStorageUnitName(ctx context.Context, path string) (string, error) {
	out, err := RunCommand(ctx, "/usr/bin/systemd-escape", "--path", "--suffix=mount", "--", path)
	name := strings.TrimSpace(out)
	if err != nil || filepath.Base(name) != name || !strings.HasSuffix(name, ".mount") || strings.ContainsAny(name, " /\t\n\r") {
		return "", errors.New("MySQL 迁移挂载单元名无法核对")
	}
	return name, nil
}

func mysqlStorageUnitFiles(ctx context.Context, receipt mysqlStorageStageReceipt) (mysqlStorageMountFiles, error) {
	var out mysqlStorageMountFiles
	where := mysqlDir(receipt.ServerID) + "/data"
	unit, err := mysqlStorageUnitName(ctx, where)
	if err != nil {
		return out, err
	}
	dependency, err := mysqlStorageUnitName(ctx, receipt.Selection.Target)
	if err != nil {
		return out, err
	}
	stage := mysqlStorageStagePath(receipt.Selection, receipt.JobID) + "/data"
	out = mysqlStorageMountFiles{
		unit:    unit,
		dropDir: mysqlUnit(receipt.ServerID) + ".d",
		mount:   fmt.Appendf(nil, "# 云栈 MySQL 迁移 %s\n[Unit]\nDescription=Cloud Panel MySQL data volume %s\nBindsTo=%s\nAfter=%s\nAssertPathIsMountPoint=%s\n\n[Mount]\nWhat=%s\nWhere=%s\nType=none\nOptions=bind,nodev,nosuid,noexec\n", receipt.JobID, receipt.ServerID, dependency, dependency, receipt.Selection.Target, stage, where),
		dropIn:  fmt.Appendf(nil, "# 云栈 MySQL 迁移 %s\n[Unit]\nBindsTo=%s\nAfter=%s\n", receipt.JobID, unit, unit),
	}
	return out, nil
}

// Publish a fully synced unit without replacing any administrator-owned file.
func publishMySQLStorageUnit(dir *os.File, name string, raw []byte) error {
	fd := int(dir.Fd())
	f, err := os.CreateTemp("/proc/self/fd/"+strconv.Itoa(fd), ".mysql-unit-")
	if err != nil {
		return err
	}
	tmp := filepath.Base(f.Name())
	defer unix.Unlinkat(fd, tmp, 0)
	if err = f.Chmod(0644); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := unix.Renameat2(fd, tmp, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}

func currentMySQLStorageUnit(dir *os.File, name string, want []byte) (bool, error) {
	f, err := coldStorageOpen(dir, name, unix.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := coldStorageStat(f)
	if err != nil || info.Mode != unix.S_IFREG|0644 || info.Uid != 0 || info.Gid != 0 || info.Nlink != 1 {
		return false, errors.New("已有 MySQL 挂载单元权限或类型不符")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(len(want)+1)))
	if err != nil || !bytes.Equal(raw, want) {
		return false, errors.New("已有 MySQL 挂载单元与原迁移回执不符")
	}
	return true, nil
}
