//go:build linux

package executor

import (
	"context"
	"errors"
	"math"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/diskusage"
)

func mysqlStorageMount(inventory diskusage.Inventory, path string) (selected diskusage.Mount, ok bool) {
	for _, mount := range inventory.Mounts {
		if !strings.HasPrefix(path+"/", strings.TrimSuffix(mount.Point, "/")+"/") {
			continue
		}
		switch {
		case len(mount.Point) > len(selected.Point):
			selected, ok = mount, true
		case len(mount.Point) == len(selected.Point):
			ok = false
		}
	}
	return selected, ok && !selected.Stacked && selected.Actionable && selected.Class == "local" && inventory.LocalLookup(selected.ID)
}

func mysqlStorageIdentity(f *os.File, mount diskusage.Mount, uid, gid uint32) (unix.Statx_t, error) {
	var state unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_INO | unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, mask, &state); err != nil ||
		state.Mask&mask != mask || state.Mode&unix.S_IFMT != unix.S_IFDIR ||
		state.Mode&0022 != 0 || state.Uid != uid || state.Gid != gid ||
		strconv.FormatUint(state.Mnt_id, 10) != mount.ID || state.Dev_major != mount.Major || state.Dev_minor != mount.Minor {
		return state, errors.New("MySQL 数据目录归属或挂载身份无法核对")
	}
	return state, nil
}

func mysqlStorageCapacity(ctx context.Context, data *os.File) (total, available string, err error) {
	// Run the potentially blocking filesystem query in a subprocess on the
	// held directory descriptor. It never resolves a browser-supplied path.
	cmd := exec.CommandContext(ctx, "/usr/bin/stat", "--file-system", "--format=%S %b %a", "/proc/self/fd/3")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.ExtraFiles = []*os.File{data}
	cmd.WaitDelay = time.Second
	raw, err := cmd.Output()
	if err != nil {
		return "", "", err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		return "", "", errors.New("文件系统容量回执无效")
	}
	size, sizeErr := strconv.ParseUint(fields[0], 10, 64)
	blocks, blocksErr := strconv.ParseUint(fields[1], 10, 64)
	free, freeErr := strconv.ParseUint(fields[2], 10, 64)
	if sizeErr != nil || blocksErr != nil || freeErr != nil || size == 0 || blocks == 0 ||
		blocks == math.MaxUint64 || blocks > math.MaxUint64/size || free > blocks {
		return "", "", errors.New("文件系统容量无法核对")
	}
	return strconv.FormatUint(size*blocks, 10), strconv.FormatUint(size*free, 10), nil
}

func mysqlStorageAccount(id string) (uint32, uint32, error) {
	account, err := user.Lookup(mysqlUser(id))
	if err != nil || account.Name != "panel-mysql-"+id {
		return 0, 0, errors.New("MySQL 实例服务账户无法核对")
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return 0, 0, errors.New("MySQL 数据目录的服务账户无效")
	}
	return uint32(uid), uint32(gid), nil
}

func observeMySQLStorage(ctx context.Context, server core.DatabaseServer) (out core.MySQLStorageSnapshot, err error) {
	binding, err := mysqlStorageBindingForServer(server)
	if err != nil {
		return out, err
	}
	physical := ""
	if binding.Phase == "active" {
		live, err := observeBoundMySQLStorage(binding.Receipt)
		if err != nil {
			return out, err
		}
		defer live.Close()
		physical = binding.Receipt.Selection.Target
	}
	path := mysqlDir(server.ID) + "/data"
	uid, gid, err := mysqlStorageAccount(server.ID)
	if err != nil {
		return out, err
	}
	inventory, err := diskusage.ReadInventory()
	if err != nil {
		return out, err
	}
	mount, ok := mysqlStorageMount(inventory, path)
	if !ok {
		return out, errors.New("MySQL 数据目录所在挂载点无法安全核对")
	}
	data, err := coreRecoveryOpenDirectory(path)
	if err != nil {
		return out, err
	}
	defer data.Close()
	before, err := mysqlStorageIdentity(data, mount, uid, gid)
	if err != nil {
		return out, err
	}
	total, available, err := mysqlStorageCapacity(ctx, data)
	if err != nil {
		return out, err
	}
	currentInventory, err := diskusage.ReadInventory()
	if err != nil {
		return out, err
	}
	current, ok := mysqlStorageMount(currentInventory, path)
	if !ok || current.BindingSHA != mount.BindingSHA || ctx.Err() != nil {
		return out, errors.New("MySQL 数据目录挂载状态已变化")
	}
	reopened, err := coreRecoveryOpenDirectory(path)
	if err != nil {
		return out, err
	}
	defer reopened.Close()
	after, err := mysqlStorageIdentity(reopened, current, uid, gid)
	if err != nil || before.Ino != after.Ino {
		return out, errors.New("MySQL 数据目录读取期间变化")
	}
	return core.MySQLStorageSnapshot{ServerID: server.ID, ReleaseID: server.ReleaseID, DataDirectory: path,
		Filesystem: current.Filesystem, MountPoint: current.Point, PhysicalMountPoint: physical, ReadOnly: current.ReadOnly,
		TotalBytes: total, AvailableBytes: available, SampledAt: core.Now()}, nil
}

func serveMySQLStorage(w http.ResponseWriter, r *http.Request) {
	withManagedMySQLStorage(w, r, 6*time.Second, func(ctx context.Context, server core.DatabaseServer) (any, error) {
		out, err := observeMySQLStorage(ctx, server)
		if err != nil || !out.ValidFor(server) {
			return nil, errors.New("MySQL 数据目录或文件系统容量暂不可核对")
		}
		return out, nil
	})
}

func withManagedMySQLStorage(w http.ResponseWriter, r *http.Request, timeout time.Duration, observe func(context.Context, core.DatabaseServer) (any, error)) {
	id := r.PathValue("id")
	if !core.ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusNotFound, map[string]string{"error": "MySQL 实例不存在"})
		return
	}
	dir, err := openManagedMySQLConfig(id)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "MySQL 实例配置目录无法核对"})
		return
	}
	defer dir.Close()
	var original, current mysqlManifest
	if err := readPrivateMySQLJSONAt(dir, "instance.json", 4096, &original); err != nil ||
		!original.Ready || !core.ValidDatabaseServer(original.Server) || original.Server.ID != id ||
		inspectManagedMySQLConfig(dir, original).State != "ready" {
		respond(w, http.StatusConflict, map[string]string{"error": "原 MySQL 实例配置无法核对"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	out, err := observe(ctx, original.Server)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	if err := readPrivateMySQLJSONAt(dir, "instance.json", 4096, &current); err != nil || original != current || ctx.Err() != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "MySQL 实例在读取期间变化"})
		return
	}
	respond(w, http.StatusOK, out)
}
