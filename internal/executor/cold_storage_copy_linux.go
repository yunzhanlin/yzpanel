//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type coldStorageReceipt struct {
	Files       int    `json:"files"`
	Directories int    `json:"directories"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
}

var errColdStorageDrift = errors.New("冷数据校验期间目录或文件身份发生变化")
var errColdStorageType = errors.New("数据卷含符号链接、挂载、硬链接、特殊文件或扩展属性")

// The caller holds exclusive maintenance authority, has proved the service
// stopped cleanly and has pinned both directories. A destination, when given,
// must be new and remain inaccessible to the service until its receipt is
// durable. The original is read with O_NOATIME and is never written.
func inspectColdStorage(ctx context.Context, source, destination *os.File, prepare coldStoragePolicy) (coldStorageReceipt, error) {
	var empty coldStorageReceipt
	if os.Geteuid() != 0 || source == nil {
		return empty, errors.New("冷数据校验需要 Root 执行器持有目录")
	}
	src, err := coldStorageOpen(source, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME, 0)
	if err != nil {
		return empty, err
	}
	defer src.Close()
	from, err := coldStorageStat(src)
	if err != nil {
		return empty, err
	}
	var dst *os.File
	if destination != nil {
		dst, err = coldStorageOpen(destination, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return empty, err
		}
		defer dst.Close()
		to, err := coldStorageStat(dst)
		if err != nil || from.Dev == to.Dev && from.Ino == to.Ino {
			return empty, errors.New("冷拷贝需要两个不同的数据目录")
		}
		if list, err := dst.ReadDir(1); len(list) != 0 || !errors.Is(err, io.EOF) {
			return empty, errors.New("冷拷贝目标目录已有内容")
		}
	}
	walk := coldStorageWalk{ctx: ctx, digest: sha256.New(), prepare: prepare}
	if err := walk.directory(src, dst, ".", from, 0); err != nil {
		return empty, err
	}
	walk.result.SHA256 = fmt.Sprintf("%x", walk.digest.Sum(nil))
	return walk.result, nil
}

// prepare validates ownership and modes before hashing each entry. RabbitMQ's
// official image also normalizes its preexisting sticky volume root mode.
type coldStoragePolicy func(unix.Stat_t, bool) (unix.Stat_t, error)

type coldStorageWalk struct {
	ctx     context.Context
	digest  hash.Hash
	result  coldStorageReceipt
	prepare coldStoragePolicy
}

func coldStorageStat(f *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(int(f.Fd()), &stat)
	return stat, err
}

func coldStorageOpen(parent *os.File, name string, flags int, mode uint64) (*os.File, error) {
	flags |= unix.O_CLOEXEC | unix.O_NOFOLLOW
	if flags&unix.O_PATH == 0 {
		flags |= unix.O_NONBLOCK
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
		Flags: uint64(flags), Mode: mode,
		Resolve: siteOneMountResolve,
	})
	if err != nil {
		return nil, fmt.Errorf("卷目录项无法安全打开: %w", err)
	}
	return os.NewFile(uintptr(fd), "/proc/self/fd/"+strconv.Itoa(fd)), nil
}

func checkColdStorageFile(file *os.File, expected unix.Stat_t) error {
	actual, err := coldStorageStat(file)
	if err != nil || !sameRecoveryStageSource(expected, actual) {
		return errColdStorageDrift
	}
	return rejectColdStorageXattrs(file)
}

func rejectColdStorageXattrs(file *os.File) error {
	n, err := unix.Flistxattr(int(file.Fd()), nil)
	if err != nil && !errors.Is(err, unix.ENOTSUP) {
		return fmt.Errorf("冷数据校验无法读取文件扩展属性: %w", err)
	}
	if n != 0 {
		return fmt.Errorf("%w (extended attributes)", errColdStorageType)
	}
	return nil
}

func coldStorageMetadata(file *os.File, metadata unix.Stat_t) error {
	fd := int(file.Fd())
	if err := unix.Fchown(fd, int(metadata.Uid), int(metadata.Gid)); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, metadata.Mode&0777); err != nil {
		return err
	}
	times := []unix.Timespec{metadata.Atim, metadata.Mtim}
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, file.Name(), times, 0); err != nil {
		return fmt.Errorf("冷数据校验保留时间戳: %w", err)
	}
	return file.Sync()
}

func (c *coldStorageWalk) directory(source, destination *os.File, path string, original unix.Stat_t, depth int) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if depth > 128 || c.result.Files+c.result.Directories >= 1_000_000 {
		return errors.New("数据卷目录层级或条目数超过冷数据校验限制")
	}
	metadata, err := c.prepare(original, depth == 0)
	if err != nil {
		return err
	}
	if err := checkColdStorageFile(source, original); err != nil {
		return err
	}
	if destination != nil {
		if err := rejectColdStorageXattrs(destination); err != nil {
			return err
		}
	}
	entries, err := source.ReadDir(1_000_000 - c.result.Files - c.result.Directories + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) > 1_000_000-c.result.Files-c.result.Directories {
		return errors.New("数据卷目录条目数超过冷数据校验限制")
	}
	// Deterministic depth-first receipts do not depend on a filesystem's
	// directory enumeration order.
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	c.result.Directories++
	fmt.Fprintf(c.digest, "D %q %o %d %d %d %d\n", path, metadata.Mode&0777, metadata.Uid, metadata.Gid, metadata.Mtim.Sec, metadata.Mtim.Nsec)
	for _, entry := range entries {
		if err := c.entry(source, destination, path, entry.Name(), depth); err != nil {
			return err
		}
	}
	if err := checkColdStorageFile(source, original); err != nil {
		return err
	}
	if destination == nil {
		return nil
	}
	return coldStorageMetadata(destination, metadata)
}

func (c *coldStorageWalk) entry(source, destination *os.File, path, name string, depth int) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if c.result.Files+c.result.Directories >= 1_000_000 {
		return errors.New("数据卷条目数超过冷数据校验限制")
	}
	// Inspect an inert descriptor first. The following read opens that
	// exact inode even if its name changes after initial inspection.
	pin, err := coldStorageOpen(source, name, unix.O_PATH, 0)
	if err != nil {
		return err
	}
	defer pin.Close()
	info, err := coldStorageStat(pin)
	if err != nil {
		return err
	}
	kind := info.Mode & unix.S_IFMT
	if kind != unix.S_IFDIR && (kind != unix.S_IFREG || info.Nlink != 1 || info.Size < 0) {
		return fmt.Errorf("%w (entry type %#o, links %d)", errColdStorageType, kind, info.Nlink)
	}
	openFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOATIME
	if kind == unix.S_IFDIR {
		openFlags |= unix.O_DIRECTORY
	}
	fd, err := unix.Open(pin.Name(), openFlags, 0)
	if err != nil {
		return err
	}
	src := os.NewFile(uintptr(fd), pin.Name())
	defer src.Close()
	child := path + "/" + name
	if kind == unix.S_IFDIR {
		var dst *os.File
		if destination != nil {
			if err := unix.Mkdirat(int(destination.Fd()), name, 0700); err != nil {
				return err
			}
			dst, err = coldStorageOpen(destination, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				return err
			}
			defer dst.Close()
		}
		if err := c.directory(src, dst, child, info, depth+1); err != nil {
			return err
		}
	} else if err := c.file(src, destination, name, child, info); err != nil {
		return err
	}
	var visible unix.Stat_t
	if err := diskUsageEntryStat(source, name, &visible); err != nil || !sameRecoveryStageSource(info, visible) {
		return errColdStorageDrift
	}
	return nil
}

func (c *coldStorageWalk) file(source, destination *os.File, name, path string, sourceInfo unix.Stat_t) error {
	if sourceInfo.Size > 1<<40-c.result.Bytes {
		return errors.New("数据目录逻辑容量超过 1 TiB")
	}
	metadata, err := c.prepare(sourceInfo, false)
	if err != nil {
		return err
	}
	if err := checkColdStorageFile(source, sourceInfo); err != nil {
		return err
	}
	sourceHash := sha256.New()
	writer := io.Writer(sourceHash)
	var dst *os.File
	if destination != nil {
		dst, err = coldStorageOpen(destination, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer dst.Close()
		if err := rejectColdStorageXattrs(dst); err != nil {
			return err
		}
		writer = io.MultiWriter(dst, sourceHash)
	}
	n, err := io.Copy(writer, &contextReader{ctx: c.ctx, r: io.LimitReader(source, sourceInfo.Size+1)})
	if err != nil {
		return err
	}
	if n != sourceInfo.Size {
		return errColdStorageDrift
	}
	if err := checkColdStorageFile(source, sourceInfo); err != nil {
		return err
	}
	if dst != nil {
		if err := verifyColdStorageWrittenFile(c.ctx, dst, n, sourceHash.Sum(nil)); err != nil {
			return err
		}
		if err := coldStorageMetadata(dst, metadata); err != nil {
			return err
		}
	}
	fmt.Fprintf(c.digest, "F %q %o %d %d %d %d %d %x\n", path, metadata.Mode&0777, metadata.Uid,
		metadata.Gid, metadata.Mtim.Sec, metadata.Mtim.Nsec, n, sourceHash.Sum(nil))
	c.result.Files++
	c.result.Bytes += n
	return nil
}

func verifyColdStorageWrittenFile(ctx context.Context, file *os.File, size int64, want []byte) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	digest := sha256.New()
	read, err := io.Copy(digest, &contextReader{ctx: ctx, r: io.LimitReader(file, size+1)})
	if err != nil {
		return err
	}
	if read != size || !bytes.Equal(want, digest.Sum(nil)) {
		return errors.New("冷拷贝副本的完整内容摘要无法核对")
	}
	return nil
}
