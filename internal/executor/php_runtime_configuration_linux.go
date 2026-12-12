//go:build linux

package executor

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func readPHPRuntimeIni(directory *os.File) ([]byte, error) {
	const name = "php.ini"
	parent := int(directory.Fd())
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	var original, current unix.Stat_t
	if err = unix.Fstat(fd, &original); err != nil {
		return nil, err
	}
	const unsafeModes = unix.S_ISUID | unix.S_ISGID | unix.S_ISVTX | 0022
	if original.Mode&unix.S_IFMT != unix.S_IFREG || original.Mode&unsafeModes != 0 ||
		original.Uid != 0 || original.Nlink != 1 || original.Size < 1 || original.Size > core.PHPIniReadLimit {
		return nil, errors.New("php.ini 文件身份、权限或大小异常")
	}
	data, err := io.ReadAll(io.LimitReader(f, core.PHPIniReadLimit+1))
	if err != nil || int64(len(data)) != original.Size ||
		unix.Fstatat(parent, name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		current.Dev != original.Dev || current.Ino != original.Ino || current.Ctim != original.Ctim {
		return nil, errors.New("php.ini 读取期间发生变化")
	}
	return data, nil
}

func servePHPRuntimeConfiguration(w http.ResponseWriter, r *http.Request) {
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || release.Family != "php" || r.URL.RawQuery != "" {
		respond(w, http.StatusNotFound, map[string]string{"error": "PHP 运行时选择无效"})
		return
	}
	lock, err := runtimeUseLock()
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 运行时状态正在变化"})
		return
	}
	defer lock.Close()
	if _, err := LoadRuntime(release.ID); err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 已安装版本无法核对"})
		return
	}
	path := release.Prefix() + "/etc/php.ini"
	dir, err := openMariaDBCredentialRoot(filepath.Dir(path))
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 配置目录无法核对"})
		return
	}
	defer dir.Close()
	data, err := readPHPRuntimeIni(dir)
	out := core.PHPRuntimeConfiguration{
		ReleaseID: release.ID, Path: path,
		Content: string(data), SHA256: core.Hash(string(data)),
	}
	if err != nil || !out.ValidFor(release) || r.Context().Err() != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 基础配置文件无法核对"})
		return
	}
	respond(w, http.StatusOK, out)
}
