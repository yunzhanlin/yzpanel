//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Only the original running worker may reuse a verified program digest.
// Linux denies writes to the inode of the executing image on ext4. Keep that
// inode open for the lease, and recheck the kernel executable, the trusted
// release name and full metadata at each boundary. Other filesystems keep
// the ordinary complete read. Independent observers never use this proof.
type intrusionStartupExecutable struct {
	program intrusionBackendProgram
	file    *os.File
	info    os.FileInfo
}

func pinIntrusionStartupExecutable(path string) (intrusionBackendProgram, *intrusionStartupExecutable, error) {
	bad := errors.New("启动协调无法固定实际运行程序")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 || strings.ContainsAny(path, " \t\r\n\x00;") {
		return intrusionBackendProgram{}, nil, bad
	}
	var proc unix.Statfs_t
	if err := unix.Statfs("/proc/self", &proc); err != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return intrusionBackendProgram{}, nil, bad
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return intrusionBackendProgram{}, nil, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		f.Close()
		program, err := intrusionBackendProgramRead(path, false)
		return program, nil, err
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil || !hardeningFileInfo(info, false) || info.Mode().Perm()&0111 == 0 || info.Size() < 1 || info.Size() > 128<<20 {
		return intrusionBackendProgram{}, nil, bad
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (128<<20)+1))
	if err != nil || n != info.Size() {
		return intrusionBackendProgram{}, nil, bad
	}
	program := intrusionBackendProgram{Path: path, SHA256: hex.EncodeToString(h.Sum(nil))}
	p := &intrusionStartupExecutable{program: program, file: f, info: info}
	if err = p.check(program); err != nil {
		return intrusionBackendProgram{}, nil, err
	}
	keep = true
	return program, p, nil
}

func (p *intrusionStartupExecutable) check(want intrusionBackendProgram) error {
	bad := errors.New("启动协调原运行程序、路径或内容绑定改变")
	if p == nil {
		current, err := intrusionBackendProgramRead(want.Path, false)
		if err != nil || current != want {
			return bad
		}
		return nil
	}
	if p.program != want || p.file == nil || p.info == nil {
		return bad
	}
	name, err := os.Readlink("/proc/self/exe")
	if err != nil || name != want.Path {
		return bad
	}
	actual, err := os.Stat("/proc/self/exe")
	if err != nil || !intrusionUpgradeSame(p.info, actual) {
		return bad
	}
	root, err := intrusionBackendProgramParent(filepath.Dir(want.Path))
	if err != nil {
		return err
	}
	defer root.Close()
	visible, ve := root.Lstat(filepath.Base(want.Path))
	after, ae := p.file.Stat()
	if ve != nil || ae != nil || !intrusionUpgradeSame(p.info, visible) || !intrusionUpgradeSame(p.info, after) {
		return bad
	}
	return nil
}
