//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

// These parameters are private fixture seams, never request or environment
// inputs. Every production caller supplies / and its actual executable.
func installedExecutorLeaseAt(root, self string) (*os.File, string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, "", errors.New("invalid installed root")
	}
	currentPath := filepath.Join(root, "opt/panel/current")
	current, e := filepath.EvalSymlinks(currentPath)
	if e != nil || filepath.Dir(current) != filepath.Join(root, "opt/panel/releases") || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$`).MatchString(filepath.Base(current)) {
		return nil, "", errors.New("operation requires a fixed installed release")
	}
	self, e = filepath.EvalSymlinks(self)
	if e != nil || self != filepath.Join(current, "bin/panel-executor") {
		return nil, "", errors.New("operation is not running the current installed executor")
	}
	fd, e := openSSHTrusted(root, "/opt/panel/releases/.release.lock", false)
	if e != nil {
		return nil, "", e
	}
	lock := os.NewFile(uintptr(fd), "installed release lease")
	keep := false
	defer func() {
		if !keep {
			lock.Close()
		}
	}()
	var initial unix.Stat_t
	if unix.Fstat(fd, &initial) != nil || initial.Size != 0 {
		return nil, "", errors.New("unsafe installed release lease size")
	}
	if e = unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); e != nil {
		return nil, "", errors.New("release update is active")
	}
	checkCurrent := func() error {
		parent, e := openSSHTrusted(root, "/opt/panel", true)
		if e != nil {
			return e
		}
		defer unix.Close(parent)
		var named unix.Stat_t
		if unix.Fstatat(parent, "current", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Mode&unix.S_IFMT != unix.S_IFLNK || named.Uid != 0 {
			return errors.New("unsafe installed current link")
		}
		now, e := filepath.EvalSymlinks(currentPath)
		if e != nil || now != current {
			return errors.New("installed release changed before lease")
		}
		other, e := openSSHTrusted(root, "/opt/panel/releases/.release.lock", false)
		if e != nil {
			return e
		}
		defer unix.Close(other)
		var a, b unix.Stat_t
		if unix.Fstat(fd, &a) != nil || unix.Fstat(other, &b) != nil || !sameRecoveryStageSource(initial, a) || !sameRecoveryStageSource(a, b) {
			return errors.New("installed release lease was replaced")
		}
		return nil
	}
	if e = checkCurrent(); e != nil {
		return nil, "", e
	}
	logical := "/opt/panel/releases/" + filepath.Base(current)
	sums, e := readInstalledInput(root, logical+"/SHA256SUMS", 4<<20)
	if e != nil {
		return nil, "", e
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		if strings.HasSuffix(line, "  bin/panel-executor") {
			if want != "" {
				return nil, "", errors.New("duplicate installed executor checksum")
			}
			want = strings.TrimSuffix(line, "  bin/panel-executor")
		}
	}
	hash := sha256.New()
	if e = streamInstalledInput(root, logical+"/bin/panel-executor", 256<<20, hash); e != nil {
		return nil, "", e
	}
	if want != hex.EncodeToString(hash.Sum(nil)) {
		return nil, "", errors.New("installed executor checksum differs")
	}
	if e = checkCurrent(); e != nil {
		return nil, "", e
	}
	keep = true
	return lock, current, nil
}

func installedExecutorLease() (*os.File, error) {
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	f, _, e := installedExecutorLeaseAt("/", self)
	return f, e
}

// Bound memory and verify the held and named inode after reading. Reading may
// change atime, but a replaced or edited installed input is never accepted.
func streamInstalledInput(root, path string, limit int64, out io.Writer) error {
	fd, e := openSSHTrusted(root, path, false)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, after, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Size < 1 || before.Size > limit {
		return errors.New("unsafe installed input size")
	}
	first := sha256.New()
	n, e := io.Copy(io.MultiWriter(out, first), io.LimitReader(f, limit+1))
	if e != nil {
		return e
	}
	if n != before.Size || unix.Fstat(fd, &after) != nil || !sameRecoveryStageSource(before, after) {
		return errors.New("installed input changed during read")
	}
	// Linux may assign two same-tick writes identical mtime/ctime. Compare a
	// second bounded read as well, rather than using timestamps as byte identity.
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	second := sha256.New()
	n, e = io.Copy(second, io.LimitReader(f, limit+1))
	if e != nil {
		return e
	}
	if n != before.Size || !bytes.Equal(first.Sum(nil), second.Sum(nil)) || unix.Fstat(fd, &after) != nil || !sameRecoveryStageSource(before, after) {
		return errors.New("installed input bytes changed during verification")
	}
	other, e := openSSHTrusted(root, path, false)
	if e != nil {
		return e
	}
	defer unix.Close(other)
	if unix.Fstat(other, &named) != nil || !sameRecoveryStageSource(after, named) {
		return errors.New("installed input was replaced")
	}
	return nil
}

func readInstalledInput(root, path string, limit int64) ([]byte, error) {
	var data strings.Builder
	if e := streamInstalledInput(root, path, limit, &data); e != nil {
		return nil, e
	}
	return []byte(data.String()), nil
}
