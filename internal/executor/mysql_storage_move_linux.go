//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

func mysqlStorageJobUnit(op core.DatabaseOperation) string {
	return "panel-mysql-storage-job-" + op.JobID + ".service"
}

func requirePersistentMySQLStorage(ctx context.Context, target string) error {
	if !core.ValidMySQLMigrationMount(target) {
		return errors.New("MySQL 目标挂载点无效")
	}
	parent, err := openMariaDBCredentialRoot(filepath.Dir(target))
	if err != nil {
		return errors.New("MySQL 目标挂载点的上级目录必须由 Root 管理")
	}
	parent.Close()
	unit, err := mysqlStorageUnitName(ctx, target)
	if err != nil {
		return err
	}
	raw, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "--value", "-p", "FragmentPath", "--", unit)
	if err != nil {
		return err
	}
	fragment := strings.TrimSpace(raw)
	// A mounted device alone is insufficient. At reboot the dependency must
	// be loadable from a persistent mount unit or the system's fstab generator.
	if fragment != mysqlStorageUnitRoot+"/"+unit && fragment != "/run/systemd/generator/"+unit &&
		fragment != "/run/systemd/generator.early/"+unit && fragment != "/run/systemd/generator.late/"+unit {
		return errors.New("目标盘需要通过 /etc/fstab 或持久 systemd 挂载单元配置")
	}
	return nil
}

func startMySQLStorageJob(ctx context.Context, op core.DatabaseOperation) error {
	target := op.StorageMove.Target
	if err := requirePersistentMySQLStorage(ctx, target); err != nil {
		return err
	}
	program, err := os.Readlink("/proc/self/exe")
	if err != nil || !filepath.IsAbs(program) || filepath.Base(program) != "panel-executor" {
		return errors.New("无法核对实际运行的 MySQL 迁移执行器")
	}
	paths := strings.Join([]string{mysqlConfig(op.Server.ID), target, mysqlStorageUnitRoot, mysqlJobs}, " ")
	_, err = RunCommand(ctx, "/usr/bin/systemd-run", "--quiet", "--no-block", "--collect", "--no-ask-password",
		"--unit="+mysqlStorageJobUnit(op), "--property=Type=oneshot", "--property=TimeoutStartSec=60min",
		"--property=UMask=0077", "--property=PrivateTmp=yes", "--property=ProtectHome=yes",
		"--property=ProtectSystem=strict", "--property=NoNewPrivileges=yes",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths="+paths,
		program, "--database-job", op.JobID)
	return err
}

// A pending record fences the old volume before the first persistent mount
// change. Replays with the same payload either finish the original publication
// or fail with both copies held. An active record is never rolled back by a
// retry, since SQL may have written newer data to that copy.
func moveStoppedMySQLStorage(ctx context.Context, op core.DatabaseOperation, add func(string)) error {
	cfg, err := openManagedMySQLConfig(op.Server.ID)
	if err != nil {
		return err
	}
	defer cfg.Close()
	var manifest mysqlManifest
	if err := readPrivateMySQLJSONAt(cfg, "instance.json", 4096, &manifest); err != nil ||
		!manifest.Ready || manifest.Server.ID != op.Server.ID || manifest.Server.Port != op.Server.Port ||
		manifest.Server.ReleaseID != op.Server.ReleaseID || inspectManagedMySQLConfig(cfg, manifest).State != "ready" {
		return errors.New("无法核对原 MySQL 配置")
	}
	switchRecord, switchErr := readMySQLStorageSwitch(cfg, op.Server)
	if switchErr == nil {
		return resumeMySQLStorageSwitch(ctx, cfg, op, switchRecord, add)
	}
	if !errors.Is(switchErr, os.ErrNotExist) {
		return switchErr
	}
	binding, err := readMySQLStorageBinding(cfg, op.Server)
	if err == nil && binding.Phase == "active" && binding.Receipt.JobID != op.JobID {
		return startMySQLStorageSwitch(ctx, cfg, op, binding.Receipt, add)
	}
	prior := err == nil
	if !prior && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if prior {
		if binding.Receipt.JobID != op.JobID || binding.Receipt.Selection != *op.StorageMove {
			return errors.New("该实例已有不同的数据迁移，请核对原任务")
		}
		if binding.Phase == "active" {
			return verifyMySQLStorageBinding(op.Server, false)
		}
	}
	if err := requirePersistentMySQLStorage(ctx, op.StorageMove.Target); err != nil {
		return err
	}
	if !prior {
		staged, err := stageMySQLStorageCopy(ctx, op.Server, op.JobID, *op.StorageMove)
		if err != nil {
			return err
		}
		binding = mysqlStorageBinding{Phase: "pending", Receipt: staged}
		add(fmt.Sprintf("独立副本已核对，%d 个文件，%d 字节", staged.Content.Files, staged.Content.Bytes))
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(op.Server.ID)); err != nil {
		return err
	}
	if err := publishMySQLStorageBinding(ctx, cfg, op.Server, binding, prior); err != nil {
		current, proofErr := readMySQLStorageBinding(cfg, op.Server)
		if proofErr == nil && current == binding {
			restoreCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			if cleanupErr := withdrawMySQLStorageBinding(restoreCtx, cfg, op.Server, binding); cleanupErr != nil {
				return errors.Join(err, fmt.Errorf("已保留原数据与迁移副本，实例冻结在原迁移任务: %w", cleanupErr))
			}
			add("迁移未生效，原数据路径与停机状态已核对，独立副本留作核查")
		}
		return err
	}
	add("实际挂载与持久启动依赖已核对，原数据已保留。实例仍为停机状态")
	return nil
}

func publishMySQLStorageBinding(ctx context.Context, cfg *os.File, server core.DatabaseServer, binding mysqlStorageBinding, prior bool) error {
	receipt := binding.Receipt
	files, err := mysqlStorageUnitFiles(ctx, receipt)
	if err != nil {
		return err
	}
	root, err := openMariaDBCredentialRoot(mysqlStorageUnitRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	alreadyUnit, err := currentMySQLStorageUnit(root, files.unit, files.mount)
	if err != nil || alreadyUnit && !prior {
		return errors.New("MySQL 数据目录已有自定义挂载单元")
	}
	alreadyDrop := false
	drop, err := openMariaDBCredentialChild(root, files.dropDir, false)
	if err == nil {
		alreadyDrop, err = currentMySQLStorageUnit(drop, mysqlStorageDropIn, files.dropIn)
		drop.Close()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) || alreadyDrop && !prior {
		return errors.New("MySQL 实例已有其他存储启动依赖")
	}

	if !prior {
		if err := writeMySQLStorageBinding(cfg, binding); err != nil {
			return err
		}
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(server.ID)); err != nil {
		return err
	}
	// After fencing startup, verify the original contents again. An
	// interrupted publication may instead already have our verified bind.
	live, liveErr := observeBoundMySQLStorage(receipt)
	if liveErr == nil {
		live.Close()
		if !prior || !alreadyUnit {
			return errors.New("MySQL 迁移挂载缺少原任务的持久定义")
		}
	} else if err := verifyOriginalMySQLStorageTree(ctx, receipt); err != nil {
		return err
	}
	if !alreadyUnit {
		if err := publishMySQLStorageUnit(root, files.unit, files.mount); err != nil {
			return err
		}
	}
	if !alreadyDrop {
		if err := unix.Mkdirat(int(root.Fd()), files.dropDir, 0755); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		if err := root.Sync(); err != nil {
			return err
		}
		drop, err := openMariaDBCredentialChild(root, files.dropDir, false)
		if err != nil {
			return err
		}
		err = publishMySQLStorageUnit(drop, mysqlStorageDropIn, files.dropIn)
		drop.Close()
		if err != nil {
			return err
		}
	}
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return err
	}
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "start", "--", files.unit); err != nil {
		return err
	}
	if err := verifyMySQLStorageDependencies(ctx, server.ID, files); err != nil {
		return err
	}
	live, err = observeBoundMySQLStorage(receipt)
	if err != nil {
		return err
	}
	defer live.Close()
	content, err := inspectColdStorage(ctx, live, nil, mysqlColdStoragePolicy(receipt.UID, receipt.GID))
	if err != nil || content != receipt.Content {
		return errors.New("MySQL 迁移后的数据副本与冷复制回执不符")
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(server.ID)); err != nil {
		return err
	}
	binding.Phase = "active"
	return writeMySQLStorageBinding(cfg, binding)
}

func verifyMySQLStorageDependencies(ctx context.Context, id string, files mysqlStorageMountFiles) error {
	unit, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "--value", "-p", "FragmentPath", "--", files.unit)
	if err != nil || strings.TrimSpace(unit) != mysqlStorageUnitRoot+"/"+files.unit {
		return errors.New("实际 MySQL 挂载单元与持久配置不符")
	}
	seen, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "-p", "BindsTo,After", "--", mysqlUnit(id))
	if err != nil {
		return err
	}
	found := 0
	for _, line := range strings.Split(strings.TrimSpace(seen), "\n") {
		property, values, ok := strings.Cut(line, "=")
		if ok && (property == "BindsTo" || property == "After") {
			for _, value := range strings.Fields(values) {
				if value == files.unit {
					found++
					break
				}
			}
		}
	}
	if found != 2 {
		return errors.New("原 MySQL 实例未加载必要的挂载依赖")
	}
	return nil
}

func verifyOriginalMySQLStorageTree(ctx context.Context, receipt mysqlStorageStageReceipt) error {
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return err
	}
	path := mysqlDir(receipt.ServerID) + "/data"
	mount, ok := mysqlStorageMount(inventory, path)
	if !ok || mount.Point == path || mysqlMigrationHasChildMount(inventory, path) {
		return errors.New("MySQL 原数据目录无法与已核对的未挂载目录对应")
	}
	// The ID in the original preview is meaningful only during that boot.
	// The original inode, full cold content and ownership are still required
	// before a pending operation can proceed after a reboot.
	file, inode, err := openMySQLStageVolume(inventory, path, mount.BindingSHA, receipt.UID, receipt.GID)
	if err != nil {
		return err
	}
	defer file.Close()
	proof, err := inspectColdStorage(ctx, file, nil, mysqlColdStoragePolicy(receipt.UID, receipt.GID))
	if err != nil || receipt.SourceInode != inode || proof != receipt.Content {
		return errors.New("MySQL 原数据已变化，挂载切换已停止")
	}
	return nil
}

// Only a pending operation may withdraw its own systemd definitions. The
// original directory becomes eligible for startup again only after the bound
// copy (if present) and the underlying original have been verified unchanged.
func withdrawMySQLStorageBinding(ctx context.Context, cfg *os.File, server core.DatabaseServer, binding mysqlStorageBinding) error {
	if binding.Phase != "pending" {
		return errors.New("不能恢复已经交付的旧数据路径")
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(server.ID)); err != nil {
		return err
	}
	files, err := mysqlStorageUnitFiles(ctx, binding.Receipt)
	if err != nil {
		return err
	}
	root, err := openMariaDBCredentialRoot(mysqlStorageUnitRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	ownedMount, err := currentMySQLStorageUnit(root, files.unit, files.mount)
	if err != nil {
		return err
	}
	drop, err := openMariaDBCredentialChild(root, files.dropDir, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ownedDrop := false
	if drop != nil {
		defer drop.Close()
		ownedDrop, err = currentMySQLStorageUnit(drop, mysqlStorageDropIn, files.dropIn)
		if err != nil {
			return err
		}
	}
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return err
	}
	where := mysqlDir(server.ID) + "/data"
	for _, mount := range inventory.Mounts {
		if mount.Point != where {
			continue
		}
		if !ownedMount {
			return errors.New("MySQL 数据目录已有其他挂载")
		}
		live, err := observeBoundMySQLStorage(binding.Receipt)
		if err != nil {
			return err
		}
		content, verifyErr := inspectColdStorage(ctx, live, nil, mysqlColdStoragePolicy(binding.Receipt.UID, binding.Receipt.GID))
		live.Close()
		if verifyErr != nil || content != binding.Receipt.Content {
			return errors.New("新副本已变化，拒绝回到旧数据路径")
		}
		break
	}
	if ownedMount {
		// Even if no bind is visible yet, stop the original unit and drain
		// its job before releasing the startup fence. A timed-out systemctl
		// client does not cancel the manager's accepted start.
		if _, err := RunCommand(ctx, "/usr/bin/systemctl", "stop", "--", files.unit); err != nil {
			return err
		}
		out, err := RunCommand(ctx, "/usr/bin/systemctl", "show", "--all", "-p", "ActiveState,Job", "--", files.unit)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if err != nil || len(lines) != 2 || !slices.Contains(lines, "ActiveState=inactive") || !slices.Contains(lines, "Job=") {
			return errors.New("MySQL 迁移挂载仍有未结案的系统任务")
		}
	}
	if err := verifyOriginalMySQLStorageTree(ctx, binding.Receipt); err != nil {
		return err
	}
	if ownedDrop {
		if err := removeMySQLStorageUnit(drop, mysqlStorageDropIn, files.dropIn); err != nil {
			return err
		}
	}
	if ownedMount {
		if err := removeMySQLStorageUnit(root, files.unit, files.mount); err != nil {
			return err
		}
	}
	if _, err := RunCommand(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(server.ID)); err != nil {
		return err
	}
	if latest, err := readMySQLStorageBinding(cfg, server); err != nil || latest != binding {
		return errors.New("MySQL 原迁移回执已变化")
	}
	if err := unix.Unlinkat(int(cfg.Fd()), mysqlStorageBindingName, 0); err != nil {
		return err
	}
	return cfg.Sync()
}

func removeMySQLStorageUnit(dir *os.File, name string, want []byte) error {
	found, err := currentMySQLStorageUnit(dir, name, want)
	if err != nil || !found {
		return errors.New("无法核对准备撤销的 MySQL 挂载单元")
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil {
		return err
	}
	return dir.Sync()
}
