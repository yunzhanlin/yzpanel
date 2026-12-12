//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/diskusage"
)

func mysqlMigrationDataBytes(ctx context.Context, data *os.File) (uint64, error) {
	// Follow only the inherited directory descriptor. Child links are
	// measured as links and apparent size includes sparse regions.
	cmd := exec.CommandContext(ctx, "/usr/bin/du", "--dereference-args", "--one-file-system",
		"--apparent-size", "--block-size=1", "--summarize", "--null", "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{data}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	raw, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	n, path, ok := strings.Cut(string(raw), "\t")
	value, err := strconv.ParseUint(n, 10, 64)
	if !ok || path != "/proc/self/fd/3\x00" || err != nil || value == 0 || strconv.FormatUint(value, 10) != n {
		return 0, errors.New("MySQL 数据目录大小无法核对")
	}
	return value, nil
}

func suitableMySQLMigrationMount(mount, source diskusage.Mount) bool {
	return mount.ID != source.ID && (mount.Major != source.Major || mount.Minor != source.Minor) &&
		mount.Actionable && !mount.Stacked && !mount.ReadOnly && mount.Class == "local" && mount.Root == "/" &&
		(mount.Filesystem == "ext4" || mount.Filesystem == "xfs") && core.ValidMySQLMigrationMount(mount.Point)
}

func mysqlMigrationHasChildMount(inventory diskusage.Inventory, path string) bool {
	for _, mount := range inventory.Mounts {
		if strings.HasPrefix(mount.Point, path+"/") {
			return true
		}
	}
	return false
}

func mysqlMigrationHostMounts() (diskusage.Inventory, error) {
	fd, err := unix.Open("/proc/1/mountinfo", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return diskusage.Inventory{}, err
	}
	file := os.NewFile(uintptr(fd), "host-mysql-mountinfo")
	defer file.Close()
	var fs unix.Statfs_t
	if unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return diskusage.Inventory{}, diskusage.ErrMountInventory
	}
	return diskusage.ParseMountInfo(file)
}

func mysqlMigrationTarget(ctx context.Context, host *os.Root, mount diskusage.Mount) (core.MySQLStorageMigrationTarget, error) {
	var out core.MySQLStorageMigrationTarget
	f, err := openRootPathNoLinks(host, strings.TrimPrefix(mount.Point, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if _, err = mysqlStorageIdentity(f, mount, 0, 0); err != nil {
		return out, err
	}
	_, available, err := mysqlStorageCapacity(ctx, f)
	if err != nil {
		return out, err
	}
	persistent := requirePersistentMySQLStorage(ctx, mount.Point) == nil
	return core.MySQLStorageMigrationTarget{MountPoint: mount.Point, MountID: mount.ID, Persistent: persistent,
		BindingSHA: mount.BindingSHA, Filesystem: mount.Filesystem, AvailableBytes: available}, nil
}

func observeMySQLStorageMigration(ctx context.Context, server core.DatabaseServer) (out core.MySQLStorageMigrationPreview, err error) {
	unit := mysqlUnit(server.ID)
	if err := verifyMySQLInstanceStopped(ctx, RunCommand, unit); err != nil {
		return out, err
	}
	path := mysqlDir(server.ID) + "/data"
	uid, gid, err := mysqlStorageAccount(server.ID)
	if err != nil {
		return out, err
	}
	// ProtectSystem can make the executor's private mounts read-only. Open
	// the host mounts through PID 1's fixed root and mount list.
	host, err := os.OpenRoot("/proc/1/root")
	if err != nil {
		return out, err
	}
	defer host.Close()
	inventory, err := mysqlMigrationHostMounts()
	if err != nil {
		return out, err
	}
	source, ok := mysqlStorageMount(inventory, path)
	if !ok || mysqlMigrationHasChildMount(inventory, path) {
		return out, errors.New("原数据目录包含无法核对的挂载边界")
	}
	if source.Point == path {
		binding, err := mysqlStorageBindingForServer(server)
		if err != nil || binding.Phase != "active" {
			return out, errors.New("原数据盘缺少可核验的云栈迁移回执")
		}
		bound, err := observeBoundMySQLStorage(binding.Receipt)
		if err != nil {
			return out, err
		}
		bound.Close()
	}
	data, err := openRootPathNoLinks(host, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return out, err
	}
	defer data.Close()
	identity, err := mysqlStorageIdentity(data, source, uid, gid)
	if err != nil {
		return out, err
	}
	bytes, err := mysqlMigrationDataBytes(ctx, data)
	if err != nil {
		return out, err
	}
	required, fits := core.MySQLMigrationRequiredBytes(bytes)
	if !fits {
		return out, errors.New("MySQL 数据目录大小超出可核对范围")
	}
	targets := []core.MySQLStorageMigrationTarget{}
	for _, mount := range inventory.Mounts {
		if !suitableMySQLMigrationMount(mount, source) || !inventory.LocalLookup(mount.ID) || mysqlMigrationHasChildMount(inventory, mount.Point) {
			continue
		}
		if len(targets) == core.MySQLStorageMigrationMaxTargets {
			return out, errors.New("MySQL 可核对的挂载点过多")
		}
		target, err := mysqlMigrationTarget(ctx, host, mount)
		if err != nil {
			return out, err
		}
		targets = append(targets, target)
	}
	slices.SortFunc(targets, func(left, right core.MySQLStorageMigrationTarget) int {
		return strings.Compare(left.MountPoint, right.MountPoint)
	})
	observed, err := mysqlMigrationHostMounts()
	if err != nil || ctx.Err() != nil || observed.BindingSHA != inventory.BindingSHA {
		return out, errors.New("挂载清单在检查期间变化")
	}
	current, err := openRootPathNoLinks(host, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return out, err
	}
	defer current.Close()
	currentIdentity, err := mysqlStorageIdentity(current, source, uid, gid)
	if err != nil || currentIdentity.Ino != identity.Ino || verifyMySQLInstanceStopped(ctx, RunCommand, unit) != nil {
		return out, errors.New("原数据目录或实例停机状态在检查期间变化")
	}
	return core.MySQLStorageMigrationPreview{ServerID: server.ID, ReleaseID: server.ReleaseID, Source: path,
		SourceMountID: source.ID, SourceBinding: source.BindingSHA, DataBytes: strconv.FormatUint(bytes, 10),
		RequiredBytes: strconv.FormatUint(required, 10), Targets: targets, SampledAt: core.Now()}, nil
}

func serveMySQLStorageMigrationPreview(w http.ResponseWriter, r *http.Request) {
	withManagedMySQLStorage(w, r, 15*time.Second, func(ctx context.Context, server core.DatabaseServer) (any, error) {
		server.Status = "stopped"
		if _, err := mysqlStorageBindingForServer(server); err != nil {
			return nil, err
		}
		result, err := observeMySQLStorageMigration(ctx, server)
		if err != nil || !result.ValidFor(server) {
			return nil, errors.New("MySQL 迁移条件暂不可核对")
		}
		return result, nil
	})
}
