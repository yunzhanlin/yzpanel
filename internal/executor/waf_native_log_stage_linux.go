//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type WAFNativeLogStageReport struct {
	WAFNativeLogReport
	StagingDirectory string `json:"staging_directory"`
	StagingPublished bool   `json:"staging_published"`
	StagedFiles      int    `json:"staged_files"`
}

// Publish authenticated inert history only. Metadata captured on the source
// remains private and never replaces or truncates the target's active log.
func StageWAFNativeLogHistory(ctx context.Context, component, control, passFile, output string) (WAFNativeLogStageReport, error) {
	return withRecoveryPassphrase(passFile, func(password string) (WAFNativeLogStageReport, error) {
		return stageWAFNativeLogHistoryPassword(ctx, component, control, password, output)
	})
}

func stageWAFNativeLogHistoryPassword(ctx context.Context, component, control, password, output string) (report WAFNativeLogStageReport, err error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || output == "/" {
		return report, errors.New("native log staging requires root and a new absolute private destination")
	}
	v, _, _, err := loadRecoverySetSourcePassword(control, password)
	if err != nil {
		return report, err
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer parent.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("native log staging destination exists; preserve it")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	if !filepath.IsAbs(component) || filepath.Clean(component) != component {
		return report, errors.New("native log component path invalid")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return report, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(component, "/"), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return report, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > wafNativeLogCipherMax {
		return report, errors.New("native log component must be a bounded root0600 single-link regular file")
	}
	var before unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return report, err
	}
	temporary := ".native-log-stage-" + core.ID()
	if err = unix.Mkdirat(int(parent.Fd()), temporary, 0700); err != nil {
		return report, err
	}
	fd, err := unix.Openat(int(parent.Fd()), temporary, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return report, err
	}
	anchor := os.NewFile(uintptr(fd), "private native log staging")
	defer anchor.Close()
	var identity unix.Stat_t
	if err = unix.Fstat(fd, &identity); err != nil {
		return report, err
	}
	stageRoot, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return report, err
	}
	defer stageRoot.Close()
	stage := &recoverySetStage{root: stageRoot, anchor: anchor, dirs: map[string]bool{}}
	defer func() {
		if report.StagingPublished || err == nil {
			return
		}
		cleanup := rollbackSystemRestore(stage.root, stage.created)
		var current unix.Stat_t
		check := unix.Fstatat(int(parent.Fd()), temporary, &current, unix.AT_SYMLINK_NOFOLLOW)
		if check == nil && current.Dev == identity.Dev && current.Ino == identity.Ino {
			check = unix.Unlinkat(int(parent.Fd()), temporary, unix.AT_REMOVEDIR)
		} else if check == nil {
			check = errors.New("native log temporary directory identity changed; preserve it")
		}
		err = errors.Join(err, cleanup, check)
	}()
	h := sha256.New()
	reader := &countingReader{reader: io.TeeReader(io.LimitReader(f, info.Size()+1), h)}
	report.WAFNativeLogReport, err = processNativeLogStream(ctx, reader, password, v, stage)
	if err != nil {
		return report, err
	}
	var after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return report, err
	}
	if reader.n != info.Size() || !sameRecoveryStageSource(before, after) {
		return report, errors.New("native log component changed during staging")
	}
	report.CipherBytes, report.CipherSHA256 = reader.n, hex.EncodeToString(h.Sum(nil))
	if err = stage.syncDirectories(); err != nil {
		return report, err
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = unix.Fstatat(int(parent.Fd()), temporary, &existing, unix.AT_SYMLINK_NOFOLLOW); err != nil || existing.Dev != identity.Dev || existing.Ino != identity.Ino {
		return report, errors.New("native log staging identity changed before publication")
	}
	if err = unix.Renameat2(int(parent.Fd()), temporary, int(parent.Fd()), filepath.Base(output), unix.RENAME_NOREPLACE); err != nil {
		return report, err
	}
	report.StagingPublished, report.StagingDirectory = true, output
	// Count real staged files: envelope + each logical group's manifest/logs/indexes.
	report.StagedFiles = len(stage.created)
	for _, entry := range stage.created {
		if entry.directory {
			report.StagedFiles--
		}
	}
	return report, parent.Sync()
}
