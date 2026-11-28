//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Staging publishes verified backup inputs only. It never applies control
// metadata, extracts website ZIPs, executes SQL, or starts a service.
type RecoverySetStageReport struct {
	RecoverySetReport
	StagingDirectory string `json:"staging_directory"`
	StagingPublished bool   `json:"staging_published"`
	StagedFiles      int    `json:"staged_files"`
}

func verifyExistingRecoveryStage(ctx context.Context, bundle, password, output string) (RecoverySetStageReport, error) {
	var result RecoverySetStageReport
	anchor, err := openPrivateBackupRoot(output)
	if err != nil {
		return result, err
	}
	defer anchor.Close()
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return result, err
	}
	defer root.Close()
	f, err := readRecoverySetSourceFile(bundle)
	if err != nil {
		return result, err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return result, err
	}
	h := sha256.New()
	r := &countingReader{reader: io.TeeReader(io.LimitReader(f, before.Size+1), h)}
	stage := &recoverySetStage{root: root, anchor: anchor, verifyOnly: true, expected: map[string]bool{}}
	report, err := processRecoverySetStream(ctx, r, password, stage)
	if err != nil {
		return result, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || !sameRecoveryStageSource(before, after) || r.n != before.Size {
		return result, errors.New("original collection changed")
	}
	count := 0
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if name == "." {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if d.IsDir() {
			if privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
				return errors.New("unsafe existing staging directory")
			}
			for p := range stage.expected {
				if strings.HasPrefix(p, name+"/") {
					return nil
				}
			}
			return errors.New("unexpected staging directory")
		}
		if !stage.expected[name] || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
			return errors.New("unexpected staged material")
		}
		count++
		return nil
	})
	if err != nil {
		return result, err
	}
	if count != report.Members+report.NativeWAFComponents+2 {
		return result, errors.New("existing staged material count differs")
	}
	report.CipherBytes, report.CipherSHA256 = r.n, hex.EncodeToString(h.Sum(nil))
	return RecoverySetStageReport{RecoverySetReport: report, StagingDirectory: output, StagingPublished: true, StagedFiles: count}, nil
}

func readRecoverySetSourceFile(path string) (*os.File, error) {
	all, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer all.Close()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid collection path")
	}
	f, err := openRootPathNoLinks(all, strings.TrimPrefix(path, "/"), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > recoverySetCipherMax {
		f.Close()
		return nil, errors.New("invalid collection identity")
	}
	return f, nil
}

func resumeRecoveryStage(ctx context.Context, bundle, password, output string) (RecoverySetStageReport, error) {
	var result RecoverySetStageReport
	anchor, err := openPrivateBackupRoot(output)
	if err != nil {
		return result, err
	}
	defer anchor.Close()
	root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(anchor.Fd())))
	if err != nil {
		return result, err
	}
	defer root.Close()
	fcollect, err := readRecoverySetSourceFile(bundle)
	if err != nil {
		return result, err
	}
	var manifest recoverySetManifest
	collector := &recoverySetStage{collectManifest: &manifest}
	_, err = processRecoverySetStream(ctx, fcollect, password, collector)
	fcollect.Close()
	if err != nil {
		return result, err
	}
	allowed := map[string]bool{"manifest.json": true, "control.pbackup": true}
	for _, m := range manifest.Members {
		allowed[m.Path] = true
	}
	for _, c := range manifest.NativeWAF {
		allowed[c.Path] = true
	}
	if err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if name == "." {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if d.IsDir() {
			if privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
				return errors.New("unsafe partial directory")
			}
			for p := range allowed {
				if strings.HasPrefix(p, name+"/") {
					return nil
				}
			}
			return errors.New("unknown partial directory")
		}
		if !allowed[name] || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
			return errors.New("unknown partial material")
		}
		return nil
	}); err != nil {
		return result, err
	}
	f, err := readRecoverySetSourceFile(bundle)
	if err != nil {
		return result, err
	}
	defer f.Close()
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return result, err
	}
	h := sha256.New()
	r := &countingReader{reader: io.TeeReader(io.LimitReader(f, before.Size+1), h)}
	stage := &recoverySetStage{root: root, anchor: anchor, resume: true, dirs: map[string]bool{}, expected: map[string]bool{}}
	report, err := processRecoverySetStream(ctx, r, password, stage)
	if err != nil {
		return result, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || !sameRecoveryStageSource(before, after) || r.n != before.Size {
		return result, errors.New("original source changed")
	}
	if err = anchor.Sync(); err != nil {
		return result, err
	}
	verified, err := verifyExistingRecoveryStage(ctx, bundle, password, output)
	if err != nil {
		return result, err
	}
	if verified.ID != report.ID || verified.CipherSHA256 != hex.EncodeToString(h.Sum(nil)) {
		return result, errors.New("resumed stage differs")
	}
	return verified, nil
}

type recoverySetStage struct {
	root            *os.Root
	anchor          *os.File
	created         []restoreCreatedEntry
	dirs            map[string]bool
	verifyOnly      bool
	resume          bool
	expected        map[string]bool
	collectManifest *recoverySetManifest
}

func (s *recoverySetStage) checkSpace(required int64) error {
	if s.verifyOnly || s.collectManifest != nil {
		return nil
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(s.anchor.Fd()), &st); err != nil {
		return err
	}
	if st.Bsize <= 0 || st.Bavail > uint64((1<<63-1)/st.Bsize) || int64(st.Bavail)*st.Bsize < required+int64(recoveryPreviewLimit+3)*4096 {
		return errors.New("insufficient space for verified recovery staging")
	}
	return nil
}

func (s *recoverySetStage) openFile(name string) (*os.File, error) {
	if s.verifyOnly {
		s.expected[name] = true
		return openRootPathNoLinks(s.root, name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	}
	parent := filepath.Dir(name)
	if s.resume {
		s.expected[name] = true
	}
	if parent != "." {
		parts := strings.Split(parent, "/")
		for i := range parts {
			dir := strings.Join(parts[:i+1], "/")
			if s.dirs[dir] {
				continue
			}
			if err := mkdirRootPathNoLinks(s.root, dir, 0700); err != nil && !(s.resume && errors.Is(err, unix.EEXIST)) {
				return nil, err
			}
			if !s.resume {
				if err := rememberRestoreEntry(s.root, dir, true, &s.created); err != nil {
					return nil, err
				}
			}
			s.dirs[dir] = true
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if s.resume {
		flags = os.O_RDWR | os.O_CREATE | unix.O_NONBLOCK
	}
	f, err := openRootPathNoLinks(s.root, name, flags, 0600)
	if err != nil {
		return nil, err
	}
	var identity unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &identity); err != nil {
		f.Close()
		return nil, err
	}
	if s.resume {
		info, e := f.Stat()
		if e != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 {
			f.Close()
			return nil, errors.New("unsafe original partial file")
		}
		return f, nil
	}
	s.created = append(s.created, restoreCreatedEntry{name, uint64(identity.Dev), identity.Ino, false})
	return f, nil
}

func (s *recoverySetStage) writeBytes(name string, data []byte) error {
	if s.collectManifest != nil {
		if name == "manifest.json" {
			return json.Unmarshal(data, s.collectManifest)
		}
		return nil
	}
	f, err := s.openFile(name)
	if err != nil {
		return err
	}
	if s.verifyOnly {
		defer f.Close()
		info, err := f.Stat()
		if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() != int64(len(data)) {
			return errors.New("staged file identity invalid")
		}
		got, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
		if err != nil || string(got) != string(data) {
			return errors.New("staged bytes differ")
		}
		return nil
	}
	if s.resume {
		_, err = (recoveryResumeWriter{file: f}).Write(data)
	} else {
		_, err = f.Write(data)
	}
	if err == nil && s.resume {
		info, e := f.Stat()
		if e != nil || info.Size() != int64(len(data)) {
			err = errors.New("partial metadata has extra bytes")
		}
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (s *recoverySetStage) syncDirectories() error {
	for i := len(s.created) - 1; i >= 0; i-- {
		if !s.created[i].directory {
			continue
		}
		f, err := openRootPathNoLinks(s.root, s.created[i].path, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		err = errors.Join(f.Sync(), f.Close())
		if err != nil {
			return err
		}
	}
	return s.anchor.Sync()
}

func sameRecoveryStageSource(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func StageRecoverySet(ctx context.Context, bundle, passphraseFile, output string) (report RecoverySetStageReport, err error) {
	pass, err := readPrivateSystemRestoreFile(passphraseFile, 258)
	if err != nil {
		return report, err
	}
	return stageRecoverySetPassword(ctx, bundle, strings.TrimRight(string(pass), "\r\n"), output)
}

func stageRecoverySetPassword(ctx context.Context, bundle, password, output string) (report RecoverySetStageReport, err error) {
	return stageRecoverySetPasswordCheckpoint(ctx, bundle, password, output, nil)
}

func stageRecoverySetPasswordCheckpoint(ctx context.Context, bundle, password, output string, checkpoint func(string, recoveryWAFDirectory) error) (report RecoverySetStageReport, err error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(output) || filepath.Clean(output) != output || output == "/" {
		return report, errors.New("recovery staging requires root and a new absolute destination")
	}
	if err = validateBackupPassphrase(password); err != nil {
		return report, err
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		return report, err
	}
	defer parent.Close()
	var existing unix.Stat_t
	if err = unix.Fstatat(int(parent.Fd()), filepath.Base(output), &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return report, errors.New("recovery staging destination exists; refusing to overwrite")
	} else if !errors.Is(err, unix.ENOENT) {
		return report, err
	}
	if !filepath.IsAbs(bundle) || filepath.Clean(bundle) != bundle {
		return report, errors.New("invalid recovery set input path")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return report, err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, strings.TrimPrefix(bundle, "/"), os.O_RDONLY, 0)
	if err != nil {
		return report, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > recoverySetCipherMax {
		return report, errors.New("recovery set must be a root-owned single-link 0600 bounded regular file")
	}
	var before unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return report, err
	}
	temporary := ".recovery-stage-" + core.ID()
	if err = unix.Mkdirat(int(parent.Fd()), temporary, 0700); err != nil {
		return report, err
	}
	fd, err := unix.Openat(int(parent.Fd()), temporary, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return report, err // Preserve a directory whose identity was not obtained.
	}
	anchor := os.NewFile(uintptr(fd), "private recovery staging")
	defer anchor.Close()
	var identity unix.Stat_t
	if err = unix.Fstat(fd, &identity); err != nil {
		return report, err
	}
	if checkpoint != nil {
		d, e := nativeLogDirectoryIdentity(anchor)
		if e != nil {
			return report, e
		}
		if e = checkpoint(temporary, d); e != nil {
			return report, e
		}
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
			check = errors.New("staging directory identity changed; preserving it")
		}
		err = errors.Join(err, cleanup, check)
	}()
	h := sha256.New()
	reader := &countingReader{reader: io.TeeReader(io.LimitReader(f, info.Size()+1), h)}
	report.RecoverySetReport, err = processRecoverySetStream(ctx, reader, password, stage)
	if err != nil {
		return report, err
	}
	var after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return report, err
	}
	if reader.n != info.Size() || !sameRecoveryStageSource(before, after) {
		return report, errors.New("recovery set identity changed during staging")
	}
	report.CipherBytes, report.CipherSHA256 = reader.n, hex.EncodeToString(h.Sum(nil))
	if err = stage.syncDirectories(); err != nil {
		return report, err
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if checkpoint != nil {
		d, e := nativeLogDirectoryIdentity(anchor)
		if e != nil {
			return report, e
		}
		if e = checkpoint("before_publish:"+temporary, d); e != nil {
			return report, e
		}
	}
	if err = unix.Fstatat(int(parent.Fd()), temporary, &existing, unix.AT_SYMLINK_NOFOLLOW); err != nil || existing.Dev != identity.Dev || existing.Ino != identity.Ino {
		return report, errors.New("staging directory identity changed before publication")
	}
	if err = unix.Renameat2(int(parent.Fd()), temporary, int(parent.Fd()), filepath.Base(output), unix.RENAME_NOREPLACE); err != nil {
		return report, errors.New("staging publication failed; existing destination preserved")
	}
	report.StagingPublished, report.StagingDirectory, report.StagedFiles = true, output, report.Members+report.NativeWAFComponents+2
	if err = parent.Sync(); err != nil {
		return report, errors.New("staging published but parent sync failed; inspect the same destination before retrying")
	}
	return report, nil
}
