//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type mysqlRehearsalNode struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
}
type mysqlRehearsalStateIdentity struct {
	PrivateParent mysqlRehearsalNode `json:"private_parent"`
	PublicParent  mysqlRehearsalNode `json:"public_parent"`
	State         mysqlRehearsalNode `json:"state"`
	Alias         mysqlRehearsalNode `json:"alias"`
	AliasTarget   string             `json:"alias_target"`
}
type mysqlRehearsalTreeEntry struct {
	Name   string             `json:"name"`
	Node   mysqlRehearsalNode `json:"node"`
	Bytes  int64              `json:"bytes,omitempty"`
	SHA256 string             `json:"sha256,omitempty"`
}

// No path comes from a restore request. Only the private test seam supplies
// fixture parents; the native wrapper always uses these two fixed directories.
type mysqlRehearsalCleanupFS struct{ private, public string }

func mysqlRehearsalNativeFS() mysqlRehearsalCleanupFS {
	return mysqlRehearsalCleanupFS{private: "/var/lib/private", public: "/var/lib"}
}

func rehearsalNode(info os.FileInfo) (mysqlRehearsalNode, error) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return mysqlRehearsalNode{}, errors.New("无法核对演练文件身份")
	}
	return mysqlRehearsalNode{uint64(s.Dev), s.Ino, s.Uid, s.Gid, s.Mode}, nil
}
func rehearsalFDNode(f *os.File) (mysqlRehearsalNode, error) {
	info, e := f.Stat()
	if e != nil {
		return mysqlRehearsalNode{}, e
	}
	return rehearsalNode(info)
}
func rehearsalAtNode(parent *os.File, name string) (mysqlRehearsalNode, error) {
	var s unix.Stat_t
	if e := unix.Fstatat(int(parent.Fd()), name, &s, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return mysqlRehearsalNode{}, e
	}
	return mysqlRehearsalNode{uint64(s.Dev), s.Ino, s.Uid, s.Gid, s.Mode}, nil
}

func rehearsalParent(path string, private bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("演练状态父目录无效")
	}
	root, e := os.OpenRoot("/")
	if e != nil {
		return nil, e
	}
	defer root.Close()
	f, e := openRootPathNoLinks(root, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	n, e := rehearsalFDNode(f)
	if e != nil || n.UID != 0 || n.Mode&unix.S_IFMT != unix.S_IFDIR || n.Mode&0022 != 0 || private && n.Mode&0777 != 0700 {
		f.Close()
		return nil, errors.New("演练状态父目录归属或权限异常")
	}
	return f, nil
}
func rehearsalOpenChild(parent *os.File, name string, dir bool) (*os.File, error) {
	if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || strings.ContainsRune(name, 0) {
		return nil, errors.New("演练状态子路径无效")
	}
	for _, v := range strings.Split(name, "/") {
		if v == ".." || v == "." && name != "." {
			return nil, errors.New("演练状态子路径无效")
		}
	}
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if dir {
		flags |= unix.O_DIRECTORY
	}
	fd, e := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: e}
	}
	return os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd)), nil
}

func captureMySQLRehearsalState(fs mysqlRehearsalCleanupFS, p mysqlRehearsalPlan, uid uint32) (mysqlRehearsalStateIdentity, error) {
	var pin mysqlRehearsalStateIdentity
	if uid == 0 {
		return pin, errors.New("演练状态不能由root服务持有")
	}
	a, e := rehearsalParent(fs.private, true)
	if e != nil {
		return pin, e
	}
	defer a.Close()
	b, e := rehearsalParent(fs.public, false)
	if e != nil {
		return pin, e
	}
	defer b.Close()
	if pin.PrivateParent, e = rehearsalFDNode(a); e != nil {
		return pin, e
	}
	if pin.PublicParent, e = rehearsalFDNode(b); e != nil {
		return pin, e
	}
	d, e := rehearsalOpenChild(a, p.Name, true)
	if e != nil {
		return pin, e
	}
	defer d.Close()
	if pin.State, e = rehearsalFDNode(d); e != nil {
		return pin, e
	}
	if pin.State.UID != uid || pin.State.GID != uid || pin.State.Mode&0777 != 0700 || pin.State.Device != pin.PrivateParent.Device {
		return pin, errors.New("演练状态目录与实际无特权进程不符")
	}
	if pin.Alias, e = rehearsalAtNode(b, p.Name); e != nil {
		return pin, e
	}
	if pin.Alias.UID != 0 || pin.Alias.Mode&unix.S_IFMT != unix.S_IFLNK {
		return pin, errors.New("演练状态入口不是原root管理的链接")
	}
	raw := make([]byte, 4097)
	n, e := unix.Readlinkat(int(b.Fd()), p.Name, raw)
	if e != nil || n >= len(raw) {
		return pin, errors.New("演练入口目标无法完整核对")
	}
	pin.AliasTarget = string(raw[:n])
	if pin.AliasTarget != "private/"+p.Name && pin.AliasTarget != "/var/lib/private/"+p.Name {
		return pin, errors.New("演练入口目标不是原固定私有目录")
	}
	return pin, nil
}

func verifyMySQLRehearsalParents(fs mysqlRehearsalCleanupFS, pin mysqlRehearsalStateIdentity) (*os.File, *os.File, error) {
	a, e := rehearsalParent(fs.private, true)
	if e != nil {
		return nil, nil, e
	}
	b, e := rehearsalParent(fs.public, false)
	if e != nil {
		a.Close()
		return nil, nil, e
	}
	x, e := rehearsalFDNode(a)
	y, f := rehearsalFDNode(b)
	if e != nil || f != nil || x != pin.PrivateParent || y != pin.PublicParent {
		a.Close()
		b.Close()
		return nil, nil, errors.New("原演练状态父目录身份变化")
	}
	return a, b, nil
}

func snapshotRehearsalTree(ctx context.Context, dir *os.File, owner mysqlRehearsalNode) ([]mysqlRehearsalTreeEntry, error) {
	entries := []mysqlRehearsalTreeEntry{}
	var total int64
	var walk func(*os.File, string) error
	walk = func(parent *os.File, name string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		f, e := rehearsalOpenChild(parent, name, false)
		if e != nil {
			return e
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			return e
		}
		n, e := rehearsalNode(info)
		if e != nil {
			return e
		}
		if n.UID != owner.UID || n.GID != owner.GID || n.Device != owner.Device || n.Mode&0022 != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			return errors.New("演练树有未知归属、类型、权限或文件系统")
		}
		entry := mysqlRehearsalTreeEntry{Name: name, Node: n}
		if len(entries) >= 10000 {
			return errors.New("演练清理清单条目超限")
		}
		index := len(entries)
		entries = append(entries, entry)
		if info.IsDir() {
			children, e := f.ReadDir(10001)
			if e != nil && !errors.Is(e, io.EOF) {
				return e
			}
			if len(children) > 10000 {
				return errors.New("演练目录条目超限")
			}
			for _, c := range children {
				child := c.Name()
				if name != "." {
					child = name + "/" + child
				}
				if e := walk(dir, child); e != nil {
					return e
				}
			}
		} else {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Nlink != 1 || info.Size() < 0 {
				return errors.New("演练文件存在额外链接或大小异常")
			}
			total += info.Size()
			if total > 64<<30 {
				return errors.New("演练清理校验超过64GiB上限")
			}
			h := sha256.New()
			bytes, e := io.Copy(h, io.LimitReader(&contextReader{ctx: ctx, r: f}, info.Size()+1))
			if e != nil {
				return e
			}
			after, e := f.Stat()
			if e != nil || bytes != info.Size() || !after.ModTime().Equal(info.ModTime()) {
				return errors.New("演练文件在校验时变化")
			}
			next, e := rehearsalNode(after)
			if e != nil || next != n || after.Size() != info.Size() {
				return errors.New("演练文件身份在校验时变化")
			}
			entry.Bytes, entry.SHA256 = bytes, hex.EncodeToString(h.Sum(nil))
			entries[index] = entry
		}
		return nil
	}
	if e := walk(dir, "."); e != nil {
		return nil, e
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

func verifyRehearsalTreeSubset(saved, current []mysqlRehearsalTreeEntry, partial bool) error {
	known := map[string]mysqlRehearsalTreeEntry{}
	for _, e := range saved {
		if _, ok := known[e.Name]; ok {
			return errors.New("清理清单有重复项")
		}
		known[e.Name] = e
	}
	if !partial && len(saved) != len(current) {
		return errors.New("演练清理前原文件清单已变化")
	}
	for _, e := range current {
		if old, ok := known[e.Name]; !ok || old != e {
			return errors.New("演练清理发现新文件或原文件身份/内容变化，保留现场")
		}
	}
	return nil
}

func removeRehearsalEntries(ctx context.Context, dir *os.File, privateParent *os.File, tomb string, saved []mysqlRehearsalTreeEntry, checkpoint func(string) error) error {
	byName := map[string]mysqlRehearsalTreeEntry{}
	ordered := append([]mysqlRehearsalTreeEntry{}, saved...)
	for _, e := range saved {
		byName[e.Name] = e
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := strings.Count(ordered[i].Name, "/"), strings.Count(ordered[j].Name, "/")
		if a != b {
			return a > b
		}
		return ordered[i].Name > ordered[j].Name
	})
	for _, e := range ordered {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Name == "." {
			continue
		}
		parent, eOpen := rehearsalOpenChild(dir, filepath.Dir(e.Name), true)
		if errors.Is(eOpen, os.ErrNotExist) {
			continue
		}
		if eOpen != nil {
			return eOpen
		}
		pin, eStat := rehearsalFDNode(parent)
		expected, ok := byName[filepath.Dir(e.Name)]
		if eStat != nil || !ok || pin != expected.Node {
			parent.Close()
			return errors.New("演练删除父目录已变化")
		}
		actual, eStat := rehearsalAtNode(parent, filepath.Base(e.Name))
		if errors.Is(eStat, os.ErrNotExist) {
			parent.Close()
			continue
		}
		if eStat != nil || actual != e.Node {
			parent.Close()
			return errors.New("演练删除对象已变化")
		}
		flag := 0
		if e.Node.Mode&unix.S_IFMT == unix.S_IFDIR {
			flag = unix.AT_REMOVEDIR
		}
		err := unix.Unlinkat(int(parent.Fd()), filepath.Base(e.Name), flag)
		if err == nil {
			err = parent.Sync()
		}
		parent.Close()
		if err != nil {
			return err
		}
		if checkpoint != nil {
			if err := checkpoint("after-entry-remove"); err != nil {
				return err
			}
		}
	}
	actual, err := rehearsalAtNode(privateParent, tomb)
	root, ok := byName["."]
	if err != nil || !ok || actual != root.Node {
		return errors.New("原演练隔离目录在删除前变化")
	}
	if err = unix.Unlinkat(int(privateParent.Fd()), tomb, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	return privateParent.Sync()
}

func rehearsalCleanupTreeValid(entries []mysqlRehearsalTreeEntry, pin mysqlRehearsalStateIdentity) error {
	if len(entries) == 0 || len(entries) > 10000 {
		return errors.New("演练清理清单不完整")
	}
	seen := map[string]bool{}
	root := false
	for _, e := range entries {
		if e.Name == "" || len(e.Name) > 4096 || filepath.IsAbs(e.Name) || filepath.Clean(e.Name) != e.Name || strings.ContainsRune(e.Name, 0) || e.Name == ".." || strings.HasPrefix(e.Name, "../") || seen[e.Name] {
			return errors.New("演练清理清单路径无效")
		}
		seen[e.Name] = true
		if e.Node.Device != pin.State.Device || e.Node.UID != pin.State.UID || e.Node.GID != pin.State.GID || e.Node.Mode&0022 != 0 {
			return errors.New("演练清理清单身份无效")
		}
		switch e.Node.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if e.Bytes != 0 || e.SHA256 != "" {
				return errors.New("演练目录清单异常")
			}
		case unix.S_IFREG:
			if e.Bytes < 0 || len(e.SHA256) != 64 {
				return errors.New("演练文件清单异常")
			}
		default:
			return errors.New("演练清理清单类型无效")
		}
		if e.Name == "." {
			root = e.Node == pin.State
		}
	}
	if !root {
		return errors.New("演练清理缺少原目录身份")
	}
	return nil
}

// Keep the only allocation of systemd's state name derived from a validated ID.
func rehearsalCleanupName(in mysqlRehearsalRequest) string {
	return "panel-mysql-rehearsal-" + in.AttemptID + ".retiring"
}
