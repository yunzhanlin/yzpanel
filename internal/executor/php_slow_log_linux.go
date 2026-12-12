//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

const phpSlowLogReadLimit = 32 * 1024
const phpSlowLogRotateSize = 4 * 1024 * 1024

func preparePHPSlowLog(path, id string) error {
	if !core.ValidID(id) {
		return errors.New("PHP 慢日志站点标识无效")
	}
	parent, err := openMariaDBCredentialRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(path)
	if err = unix.Mkdirat(int(parent.Fd()), name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	dir, err := openMariaDBCredentialChild(parent, name, true)
	if err != nil {
		return err
	}
	defer dir.Close()
	return ensurePHPSlowLogFile(dir, id+".log")
}

func ensurePHPSlowLogFile(dir *os.File, name string) error {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL, 0600)
	if errors.Is(err, unix.EEXIST) {
		file, err := openPrivateBackupFile(dir, name)
		if err != nil {
			return err
		}
		return file.Close()
	}
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	if err = file.Sync(); err != nil {
		return err
	}
	return dir.Sync()
}

func readPHPSlowLogTail(dir *os.File, name string, limit int) ([]byte, bool, error) {
	file, err := openPrivateBackupFile(dir, name)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	n := min(int64(limit), info.Size())
	if n == 0 {
		return nil, info.Size() > n, nil
	}
	offset := info.Size() - n
	raw := make([]byte, n)
	if _, err = file.ReadAt(raw, offset); err != nil {
		// An unexpected external truncation is not a complete observation.
		return nil, false, err
	}
	if offset > 0 {
		line := bytes.IndexByte(raw, '\n')
		if line < 0 {
			return nil, true, nil
		}
		raw = raw[line+1:]
	}
	return raw, offset > 0, nil
}

func samplePHPSlowLog(path, id string, enabled bool) (string, string, bool) {
	if !core.ValidID(id) {
		return "", "unavailable", false
	}
	dir, err := openPrivateBackupRoot(path)
	if os.IsNotExist(err) && !enabled {
		return "", "disabled", false
	}
	if err != nil {
		return "", "unavailable", false
	}
	defer dir.Close()
	state := "disabled"
	if enabled {
		state = "ready"
	}
	data, truncated, err := readPHPSlowLogTail(dir, id+".log", phpSlowLogReadLimit)
	if !enabled && os.IsNotExist(err) {
		err = nil
	}
	if err == nil && !truncated {
		var previous []byte
		previous, truncated, err = readPHPSlowLogTail(dir, id+".previous", phpSlowLogReadLimit-len(data))
		if os.IsNotExist(err) {
			err = nil
		}
		data = append(previous, data...)
	}
	if err != nil {
		return "", "unavailable", false
	}
	return strings.TrimSpace(string(data)), state, truncated
}

func rotatePHPSlowLog(dir *os.File, id string) error {
	if !core.ValidID(id) {
		return errors.New("PHP 慢日志轮转收到无效站点标识")
	}
	logName, pendingName, archiveName := id+".log", id+".rotation", id+".previous"
	var pending unix.Stat_t
	fd := int(dir.Fd())
	pendingExists := unix.Fstatat(fd, pendingName, &pending, unix.AT_SYMLINK_NOFOLLOW)
	if pendingExists != nil && !errors.Is(pendingExists, unix.ENOENT) {
		return pendingExists
	}
	if pendingExists == nil {
		file, err := openPrivateBackupFile(dir, pendingName)
		if err != nil {
			return err
		}
		file.Close()
	}
	archive, err := openPrivateBackupFile(dir, archiveName)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if archive != nil {
		archive.Close()
	}
	if pending.Size > 0 {
		// A previous swap completed before its archive was committed.
		if err := unix.Renameat(fd, pendingName, fd, archiveName); err != nil {
			return err
		}
		return dir.Sync()
	}
	active, err := openPrivateBackupFile(dir, logName)
	if err != nil {
		return err
	}
	info, err := active.Stat()
	active.Close()
	if err != nil || info.Size() < phpSlowLogRotateSize {
		return err
	}
	if err := ensurePHPSlowLogFile(dir, pendingName); err != nil {
		return err
	}
	// FPM opens each trace by filename. Keep a private live file at that
	// name throughout the swap, including when a trace is already writing.
	if err := unix.Renameat2(fd, logName, fd, pendingName, unix.RENAME_EXCHANGE); err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat(fd, pendingName, fd, archiveName); err != nil {
		return err
	}
	return dir.Sync()
}

func (s *Service) StartPHPSlowLogRotation(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.rotatePHPSlowLogs(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("PHP slow log rotation needs review: %v", err)
				}
			}
		}
	}()
}

func (s *Service) rotatePHPSlowLogs(ctx context.Context) error {
	dir, err := openPrivateBackupRoot(s.systemPath(phpSlowLogRoot))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	for {
		names, err := dir.Readdirnames(64)
		if len(names) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			id, ok := strings.CutSuffix(name, ".log")
			if ok && core.ValidID(id) {
				if err := rotatePHPSlowLog(dir, id); err != nil {
					log.Printf("PHP slow log rotation left files intact for %s: %v", id, err)
				}
			}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
	}
}
