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
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionStartupArchiveDirectory = "intrusion-startup-archives"
const intrusionStartupArchiveBytes = 12 << 20
const intrusionStartupArchiveCount = 32

var intrusionStartupArchiveRoots = [...]string{
	intrusionStartupFileDirectory, intrusionStartupProtectionDirectory, intrusionStartupGateDirectory,
}

type intrusionStartupArchive struct {
	Format         int                  `json:"format"`
	ID             string               `json:"id"`
	Attempt        string               `json:"attempt"`
	Control        string               `json:"control"`
	GuardSHA256    string               `json:"guard_sha256"`
	ObserverSHA256 map[string]string    `json:"observer_sha256"`
	Entries        []intrusionRejoinPin `json:"entries"`
	Files          map[string][]byte    `json:"files"`
}

// Only the three active ledgers of this attempt are captured. Directory
// descriptors cannot traverse links or other mounts. Binary evidence is
// included as bytes and never loaded or executed.
func (a *intrusionStartupArchive) capture(ctx context.Context, root *os.Root) error {
	return a.captureLocations(ctx, [3]*os.Root{root, root, root})
}

func (a *intrusionStartupArchive) captureLocations(ctx context.Context, roots [3]*os.Root) error {
	var total int64
	var walk func(*os.Root, *os.File, string, string, int) error
	walk = func(root *os.Root, anchor *os.File, name, onlyChild string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(a.Entries) >= 128 || depth > 5 {
			return errors.New("启动归档超过目录深度或128项容量")
		}
		before, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if onlyChild != "" && !before.IsDir() ||
			!hardeningJournalDirectoryInfo(before) && (!hardeningFileInfo(before, true) || before.Mode() != 0600 ||
				before.Size() <= 0 || before.Size() > intrusionBackendArmBytes || before.Size() > (8<<20)-total) {
			return fmt.Errorf("启动归档原项类型、权限或容量无效: %s", name)
		}
		fd, err := unix.Openat2(int(anchor.Fd()), name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), name)
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !intrusionCleanupRecordSame(before, opened) {
			return errors.New("启动归档打开期间原项改变")
		}
		var raw []byte
		if !before.IsDir() {
			raw, err = io.ReadAll(io.LimitReader(file, before.Size()+1))
			if err != nil || int64(len(raw)) != before.Size() {
				return errors.New("启动归档原字节读取不完整")
			}
			total += int64(len(raw))
			a.Files[name] = raw
		}
		pin, err := intrusionRejoinPinFor(name, before, raw)
		if err != nil {
			return err
		}
		a.Entries = append(a.Entries, pin)
		if before.IsDir() {
			children, err := file.Readdirnames(129)
			if err != nil && !errors.Is(err, io.EOF) || len(children) > 128 ||
				onlyChild != "" && (len(children) != 1 || children[0] != onlyChild) {
				return errors.New("启动归档原控制范围含其他尝试或超限")
			}
			// Kernel directory order is independent of the archived format.
			slices.Sort(children)
			for _, child := range children {
				if len(child) > 128 || !utf8.ValidString(child) || strings.ContainsAny(child, "\\ \t\r\n") {
					return errors.New("启动归档含无效原项名称")
				}
				next := ""
				if depth == 1 && name != intrusionStartupFileDirectory {
					next = a.Control
				}
				if err := walk(root, anchor, path.Join(name, child), next, depth+1); err != nil {
					return err
				}
			}
		}
		after, err := file.Stat()
		visible, visibleErr := root.Lstat(name)
		if err != nil || visibleErr != nil || !intrusionCleanupRecordSame(before, after) ||
			!intrusionCleanupRecordSame(before, visible) {
			return errors.New("启动归档读取期间原项改变")
		}
		return nil
	}
	for i, name := range intrusionStartupArchiveRoots {
		root := roots[i]
		anchor, err := root.Open(".")
		if err != nil {
			return err
		}
		err = walk(root, anchor, name, a.ID+"-"+a.Attempt, 1)
		anchor.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func intrusionStartupArchiveImage(ctx context.Context, root *os.Root, g intrusionBackendGuard, guard []byte, observer map[string][]byte) ([]byte, error) {
	a := intrusionStartupArchive{
		Format: 1, ID: g.ID, Attempt: g.Attempt, Control: g.Protection.Control,
		GuardSHA256: hardeningJournalDigest(guard), ObserverSHA256: map[string]string{}, Files: map[string][]byte{},
	}
	for _, name := range [...]string{"arm.json", "fence.json", "observation.json"} {
		if len(observer[name]) == 0 {
			return nil, errors.New("启动归档缺原观察绑定")
		}
		a.ObserverSHA256[name] = hardeningJournalDigest(observer[name])
	}
	if err := a.capture(ctx, root); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(a)
	if err != nil || len(raw) >= intrusionStartupArchiveBytes {
		return nil, errors.Join(errors.New("启动归档序列化超过固定容量"), err)
	}
	return append(raw, '\n'), nil
}

func intrusionStartupArchiveBudget(root *os.Root, additional int64) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(intrusionStartupArchiveCount + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) >= intrusionStartupArchiveCount {
		return errors.New("启动归档已达保留件数，原记录保持")
	}
	for _, name := range names {
		id, suffix := strings.CutSuffix(name, ".json")
		if !suffix || len(id) != 65 || id[32] != '-' || !core.ValidID(id[:32]) || !core.ValidID(id[33:]) {
			return errors.New("启动归档含未知名称")
		}
		info, err := root.Lstat(name)
		if err != nil || !hardeningFileInfo(info, true) || info.Mode() != 0600 || info.Size() < 1 ||
			info.Size() > intrusionStartupArchiveBytes {
			return errors.New("启动归档含不安全原项")
		}
		additional += info.Size()
	}
	if additional > 64<<20 {
		return errors.New("启动归档超过固定字节容量，原记录保持")
	}
	return nil
}

// Publication has one visible atomic step. Before linking, an interruption
// leaves only the original inputs. After linking, the same exact archive can
// be verified and synced again without replacing the inode or its contents.
func publishIntrusionStartupArchive(ctx context.Context, root *os.Root, name string, raw []byte, check func(context.Context) error) error {
	read := func() (bool, error) {
		saved, pin, err := intrusionRejoinRead(root, name, name, intrusionStartupArchiveBytes)
		if err != nil {
			return false, err
		}
		if pin.Exists && (pin.Mode != 0600 || !bytes.Equal(saved, raw)) {
			return false, errors.New("已有启动归档与原尝试的完整记录不同，保留原件")
		}
		return pin.Exists, nil
	}
	exists, err := read()
	if err != nil {
		return err
	}
	if exists {
		if err = check(ctx); err != nil {
			return err
		}
		return hardeningJournalSync(root)
	}
	if err = intrusionStartupArchiveBudget(root, int64(len(raw))); err != nil {
		return err
	}
	if err = linkIntrusionStartupRecord(ctx, root, name, raw, check); err != nil {
		return err
	}
	exists, err = read()
	if err != nil || !exists {
		return errors.Join(errors.New("启动归档发布后无法核对原字节"), err)
	}
	return nil
}

func linkIntrusionStartupRecord(ctx context.Context, root *os.Root, name string, raw []byte, check func(context.Context) error) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "anonymous-startup-archive")
	defer file.Close()
	if err = file.Chmod(0600); err != nil {
		return err
	}
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = check(ctx); err != nil {
		return err
	}
	// Use the fixed proc descriptor alias without widening capabilities.
	proc, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	var actual, alias unix.Stat_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(fd, &actual) != nil || unix.Fstatat(proc, strconv.Itoa(fd), &alias, 0) != nil ||
		actual.Dev != alias.Dev || actual.Ino != alias.Ino || actual.Nlink != 0 ||
		actual.Uid != 0 || actual.Gid != 0 || actual.Mode != unix.S_IFREG|0600 || actual.Size != int64(len(raw)) {
		return errors.New("启动归档匿名文件或实际描述符身份不符")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = unix.Linkat(proc, strconv.Itoa(fd), int(dir.Fd()), name, unix.AT_SYMLINK_FOLLOW); err != nil {
		return err
	}
	return hardeningJournalSync(root)
}
