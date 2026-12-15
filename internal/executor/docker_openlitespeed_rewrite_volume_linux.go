//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type openLiteSpeedRewriteVolume struct {
	root    *os.File
	dir     *os.File
	st      unix.Stat_t
	name    string
	hostDir string
}

func (v *openLiteSpeedRewriteVolume) close() {
	_ = v.dir.Close()
	_ = v.root.Close()
}

func openLiteSpeedOpenPath(dirfd int, name string, flags uint64) (*os.File, error) {
	fd, err := unix.Openat2(dirfd, name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

type openLiteSpeedDirectoryAuthorityKey struct{}

type openLiteSpeedDirectoryAuthority struct {
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

func openLiteSpeedDirectoryIdentity(path string, stat unix.Stat_t) openLiteSpeedDirectoryAuthority {
	return openLiteSpeedDirectoryAuthority{Path: path, Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid}
}

func (a openLiteSpeedDirectoryAuthority) valid() bool {
	return a.Inode != 0 && a.Mode&unix.S_IFMT == unix.S_IFDIR && a.Mode&0022 == 0 && a.UID != 65534 &&
		filepath.IsAbs(a.Path) && filepath.Clean(a.Path) == a.Path
}

func openLiteSpeedSiteDirectory(ctx context.Context, volume *os.File, relative, host string) (*os.File, error) {
	dir, err := openLiteSpeedOpenPath(int(volume.Fd()), relative, unix.O_RDONLY|unix.O_DIRECTORY)
	authority, authorized := ctx.Value(openLiteSpeedDirectoryAuthorityKey{}).(openLiteSpeedDirectoryAuthority)
	if errors.Is(err, unix.EXDEV) && authorized && authority.valid() && authority.Path == host && relative != "." {
		// systemd makes the one previously verified vhost directory writable
		// with a bind mount. Other mount crossings are still disallowed.
		parent, parentErr := openLiteSpeedOpenPath(int(volume.Fd()), filepath.Dir(relative), unix.O_RDONLY|unix.O_DIRECTORY)
		if parentErr != nil {
			return nil, parentErr
		}
		defer parent.Close()
		base := filepath.Base(relative)
		fd, openErr := unix.Openat2(int(parent.Fd()), base, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if openErr != nil {
			return nil, openErr
		}
		dir, err = os.NewFile(uintptr(fd), base), nil
	}
	if err != nil {
		return nil, err
	}
	if authorized {
		stat, err := coldStorageStat(dir)
		if err != nil || !authority.valid() || openLiteSpeedDirectoryIdentity(host, stat) != authority {
			dir.Close()
			return nil, errors.New("配置目录与工作器申请时的原目录不一致")
		}
	}
	return dir, nil
}

func openLiteSpeedSafeVolumeMode(st unix.Stat_t) bool {
	return (st.Mode&0022) == 0 && st.Uid != 65534
}

func openManagedOpenLiteSpeedVolume(ctx context.Context, project composeMetadata, container composeHTTPContainer, key, destination string) (*os.File, string, error) {
	type mount struct {
		Type        string
		Name        string
		Source      string
		Destination string
		RW          bool
	}
	var info struct {
		ID     string
		Mounts []mount
	}
	containerJSON, err := dockerRequest(ctx, http.MethodGet, "/containers/"+container.ID+"/json", nil, nil, 256<<10)
	if err != nil || memcachedDaemonJSON(containerJSON) != nil || json.Unmarshal(containerJSON, &info) != nil || info.ID != container.ID {
		return nil, "", errors.New("无法核对 OpenLiteSpeed 容器挂载清单")
	}
	name := project.Engine + "_" + key
	var found *mount
	for _, m := range info.Mounts {
		if m.Destination == destination {
			if found != nil || m.Type != "volume" || m.Name != name || !m.RW {
				return nil, "", errors.New("OpenLiteSpeed 挂载与受管命名卷不符")
			}
			found = &m
		} else if inside, _ := filepath.Rel(destination, m.Destination); inside != "." && inside != ".." &&
			filepath.IsLocal(inside) {
			return nil, "", errors.New("OpenLiteSpeed 命名卷含额外挂载")
		}
	}
	if found == nil {
		return nil, "", errors.New("OpenLiteSpeed 缺少受管命名卷")
	}
	volume, err := namedRabbitMQMigrationVolume(ctx, name, map[string]string{
		"com.docker.compose.project": project.Engine,
		"com.docker.compose.volume":  key,
	})
	if err != nil || volume.Mountpoint != found.Source {
		return nil, "", errors.New("无法核对 OpenLiteSpeed 命名卷标识与来源")
	}
	dockerRoot, err := rabbitMQMigrationDockerRoot(ctx)
	if err != nil {
		return nil, "", errors.New("无法核对 OpenLiteSpeed 的 Docker 数据根目录")
	}
	volumeRoot, err := openRabbitMQMigrationVolume(dockerRoot, volume)
	// The worker's single writable bind mount is the already authenticated
	// volume root only for main configuration. Recheck the host inode on entry.
	if authority, ok := ctx.Value(openLiteSpeedDirectoryAuthorityKey{}).(openLiteSpeedDirectoryAuthority); ok &&
		errors.Is(err, unix.EXDEV) && key == "server-conf" && authority.valid() && authority.Path == volume.Mountpoint &&
		volume.Mountpoint == filepath.Join(dockerRoot, "volumes", name, "_data") {
		fd, e := unix.Openat2(unix.AT_FDCWD, volume.Mountpoint, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
		if e != nil {
			return nil, "", e
		}
		volumeRoot = os.NewFile(uintptr(fd), volume.Mountpoint)
		st, e := coldStorageStat(volumeRoot)
		if e != nil || openLiteSpeedDirectoryIdentity(volume.Mountpoint, st) != authority {
			volumeRoot.Close()
			return nil, "", errors.New("OpenLiteSpeed 主配置目录身份发生变化")
		}
		err = nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("无法打开 OpenLiteSpeed 受管命名卷: %w", err)
	}
	return volumeRoot, volume.Mountpoint, nil
}

func openOpenLiteSpeedRewriteVolume(ctx context.Context, project composeMetadata, container composeHTTPContainer, selectedPath string) (*openLiteSpeedRewriteVolume, error) {
	volumeRoot, mountpoint, err := openManagedOpenLiteSpeedVolume(ctx, project, container, "server-conf", "/usr/local/lsws/conf")
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel("/usr/local/lsws/conf", selectedPath)
	if err != nil || !filepath.IsLocal(rel) {
		volumeRoot.Close()
		return nil, errors.New("OpenLiteSpeed 网站配置路径越出受管卷")
	}
	relDir := filepath.Dir(rel)
	hostDir := filepath.Join(mountpoint, relDir)
	dir, err := openLiteSpeedSiteDirectory(ctx, volumeRoot, relDir, hostDir)
	if err != nil {
		volumeRoot.Close()
		return nil, fmt.Errorf("无法打开 OpenLiteSpeed 网站配置目录: %w", err)
	}
	st, err := coldStorageStat(dir)
	rootStat, rootErr := coldStorageStat(volumeRoot)
	if err != nil || rootErr != nil || !openLiteSpeedSafeVolumeMode(st) || !openLiteSpeedSafeVolumeMode(rootStat) ||
		st.Uid != rootStat.Uid || st.Gid != rootStat.Gid || st.Dev != rootStat.Dev {
		dir.Close()
		volumeRoot.Close()
		return nil, errors.New("OpenLiteSpeed 网站配置目录的所有者、权限或设备与受管卷不符")
	}
	return &openLiteSpeedRewriteVolume{root: volumeRoot, dir: dir, st: st,
		name: filepath.Base(rel), hostDir: hostDir}, nil
}

func (v *openLiteSpeedRewriteVolume) visible() bool {
	var st unix.Stat_t
	err := unix.Lstat(v.hostDir, &st)
	return err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR &&
		st.Dev == v.st.Dev && st.Ino == v.st.Ino && st.Uid == v.st.Uid && st.Gid == v.st.Gid && openLiteSpeedSafeVolumeMode(st)
}

func sameOpenLiteSpeedConfigStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid &&
		a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func (v *openLiteSpeedRewriteVolume) read(name string) ([]byte, unix.Stat_t, error) {
	badFile := errors.New("OpenLiteSpeed 配置文件身份、权限或内容变化")
	f, err := openLiteSpeedOpenPath(int(v.dir.Fd()), name, unix.O_RDONLY)
	if err != nil {
		return nil, unix.Stat_t{}, badFile
	}
	defer f.Close()
	before, err := coldStorageStat(f)
	xattrs, xattrErr := unix.Flistxattr(int(f.Fd()), nil)
	if err != nil || xattrErr != nil && !errors.Is(xattrErr, unix.ENOTSUP) || xattrs != 0 || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Dev != v.st.Dev ||
		before.Uid != v.st.Uid || before.Gid != v.st.Gid || !openLiteSpeedSafeVolumeMode(before) ||
		before.Size < 1 || before.Size > openLiteSpeedConfigReadLimit {
		return nil, before, badFile
	}
	raw, err := io.ReadAll(io.LimitReader(f, openLiteSpeedConfigReadLimit+1))
	after, statErr := coldStorageStat(f)
	var named unix.Stat_t
	nameErr := unix.Fstatat(int(v.dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil || statErr != nil || nameErr != nil || int64(len(raw)) != before.Size || !sameOpenLiteSpeedConfigStat(before, after) || !sameOpenLiteSpeedConfigStat(after, named) || !v.visible() {
		return nil, before, badFile
	}
	return raw, before, nil
}

func (v *openLiteSpeedRewriteVolume) replace(expected, candidate []byte) error {
	before, ownership, err := v.read(v.name)
	if err != nil || !bytes.Equal(expected, before) {
		return errors.New("OpenLiteSpeed 配置已变化，请重新预览")
	}
	// Exchange and inspect the displaced inode before accepting the write.
	// A write made independently of the panel's Docker lock must survive.
	dirFD := int(v.dir.Fd())
	temp := ".panel-rewrite-" + core.ID()
	fd, err := unix.Openat(dirFD, temp, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), temp)
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = unix.Unlinkat(dirFD, temp, 0)
		}
	}()
	if _, err = f.Write(candidate); err != nil {
		return err
	}
	if err = f.Chown(int(ownership.Uid), int(ownership.Gid)); err != nil {
		return err
	}
	if err = f.Chmod(os.FileMode(ownership.Mode & 0777)); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if !v.visible() {
		return errors.New("OpenLiteSpeed 配置目录已变化")
	}
	if err = unix.Renameat2(dirFD, temp, dirFD, v.name, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	old, displaced, oldErr := v.read(temp)
	now, _, nowErr := v.read(v.name)
	if oldErr != nil || nowErr != nil || ownership.Ino != displaced.Ino || !bytes.Equal(old, expected) || !bytes.Equal(now, candidate) {
		if nowErr != nil || !bytes.Equal(now, candidate) || unix.Renameat2(dirFD, temp, dirFD, v.name, unix.RENAME_EXCHANGE) != nil {
			cleanup = false
			return errors.New("OpenLiteSpeed 配置有并发修改，已保留原文件和变更记录")
		}
		_ = v.dir.Sync()
		return errors.New("OpenLiteSpeed 配置被其他操作修改，已恢复原位")
	}
	if err = v.dir.Sync(); err != nil {
		// The journal remains authoritative even when the filesystem cannot
		// confirm durability of the exchanged names.
		cleanup = false
		return err
	}
	return nil
}
