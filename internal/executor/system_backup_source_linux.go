//go:build linux

package executor

import (
	"errors"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func openSystemArchiveSource(source systemSource) (*os.File, os.FileInfo, error) {
	if !validSystemArchivePath(source.archive) || !filepath.IsAbs(source.path) || filepath.Clean(source.path) != source.path {
		return nil, nil, errors.New("元数据源路径无效")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(source.path, "/"), os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || st.Nlink != 1 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			err = errors.New("元数据源类型、链接数或权限异常")
		} else if st.Uid != 0 {
			// The credential key belongs to Core; other collected configuration
			// and the executor's SQLite snapshot must remain Root owned.
			account, e := user.Lookup("panel")
			uid := -1
			if e == nil {
				uid, e = strconv.Atoi(account.Uid)
			}
			if source.archive != "var/lib/panel/credential-key" || e != nil || uid < 1 || uint32(uid) != st.Uid {
				err = errors.New("元数据源属主异常")
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func readOpenedSystemArchiveSource(f *os.File, before os.FileInfo, remaining int64) ([]byte, error) {
	if before.Size() < 0 || before.Size() > 64*1024*1024 || before.Size() > remaining {
		return nil, errors.New("元数据源大小超过单文件或总归档上限")
	}
	data, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	a, aok := before.Sys().(*syscall.Stat_t)
	b, bok := after.Sys().(*syscall.Stat_t)
	if !aok || !bok || len(data) != int(before.Size()) || after.Size() != before.Size() || a.Dev != b.Dev || a.Ino != b.Ino || a.Nlink != b.Nlink || a.Mode != b.Mode || a.Uid != b.Uid || a.Gid != b.Gid || a.Mtim != b.Mtim || a.Ctim != b.Ctim {
		return nil, errors.New("元数据源在读取期间发生变化，请重新备份")
	}
	return data, nil
}

func validateSystemSourcePaths(sources []systemSource) error {
	if len(sources) < 2 || len(sources) > systemRestoreEntryMax {
		return errors.New("元数据源文件数量无效")
	}
	seen := map[string]bool{}
	for _, source := range sources {
		if !validSystemArchivePath(source.archive) || seen[source.archive] {
			return errors.New("元数据归档路径无效或重复")
		}
		seen[source.archive] = true
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return errors.New("元数据文件与目录路径冲突")
			}
		}
	}
	if !seen["var/lib/panel/panel.db"] || !seen["var/lib/panel/credential-key"] {
		return errors.New("元数据源缺少面板数据库或主密钥")
	}
	return nil
}
