//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"local/panel/internal/core"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func (w *recoveryExportWork) artifactExists(name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(w.anchor.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != 0 || st.Nlink != 1 {
		return true, errors.New("unknown or unsafe recovery artifact retained")
	}
	return true, nil
}
func (w *recoveryExportWork) phase(j *recoveryExportJournal, phase string) error {
	j.Status.Phase = phase
	j.Status.UpdatedAt = core.Now()
	return w.save(*j)
}

func (w *recoveryExportWork) recordArtifact(ctx context.Context, j *recoveryExportJournal, name string) error {
	f, err := openRootPathNoLinks(w.root, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || privateBackupEntry(info, false) != nil || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > recoverySetCipherMax {
		return errors.New("invalid published recovery artifact")
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &before); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextReader{ctx: ctx, r: io.LimitReader(f, info.Size()+1)})
	if err != nil || n != info.Size() {
		return errors.New("recovery artifact read incomplete")
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || !sameRecoveryStageSource(before, after) {
		return errors.New("recovery artifact changed")
	}
	identity := recoveryExportArtifact{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil)), Device: uint64(before.Dev), Inode: before.Ino}
	if old, ok := j.Artifacts[name]; ok && old != identity {
		return errors.New("recovery artifact differs from original receipt")
	}
	if j.Artifacts == nil {
		j.Artifacts = map[string]recoveryExportArtifact{}
	}
	j.Artifacts[name] = identity
	return w.save(*j)
}

func (s *Service) executeRecoveryExport(ctx context.Context, w *recoveryExportWork, j recoveryExportJournal, password string) (err error) {
	defer func() {
		if err != nil {
			j.Status.State = "failed"
			j.Status.Error = "恢复集合生成未完成，原材料已保留；请检查备份完整性和WAF配置后创建新的任务"
			j.Status.UpdatedAt = core.Now()
			_ = w.save(j)
		}
	}()
	// Verify saved ciphertext identities before moving the interrupted phase.
	// Missing original artifacts must not silently cause regeneration.
	for name := range j.Artifacts {
		if err = w.recordArtifact(ctx, &j, name); err != nil {
			return err
		}
	}
	if err = w.phase(&j, "control"); err != nil {
		return err
	}
	b := j.Status.Backup
	f, err := openSystemBackupAt(filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(systemBackupDir, "/")), b.ID, b.Bytes, b.SHA256)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, systemBackupMax+1))
	err = errors.Join(err, f.Close())
	if err != nil || int64(len(data)) != b.Bytes {
		return errors.New("registered control backup changed")
	}
	v, err := verifySystemBundle(data, password)
	if err != nil {
		return err
	}
	if v.manifest.Format != b.Format || v.digest != b.SHA256 || v.manifest.Schema != b.Schema || v.manifest.Arch != b.Arch || v.manifest.CreatedAt != b.CreatedAt || len(v.manifest.Entries) != b.Files {
		return errors.New("registered control metadata differs")
	}
	control := filepath.Join(w.path, "control.pbackup")
	exists, err := w.artifactExists("control.pbackup")
	if err != nil {
		return err
	}
	if !exists {
		if err = recoveryBackupPublish(ctx, w.anchor, "control.pbackup", bytes.NewReader(data), int64(len(data)), b.SHA256, nil); err != nil {
			return err
		}
	}
	check, err := readPrivateSystemRestoreFile(control, systemBackupMax)
	if err != nil || wafNativeBackupDigest(check) != b.SHA256 {
		return errors.New("workspace control differs")
	}
	if err = w.recordArtifact(ctx, &j, "control.pbackup"); err != nil {
		return err
	}
	inputs := RecoveryNativeInputs{}
	if j.Status.NativeWAF {
		cfg, e := nativeLogSourcePolicy(v)
		if e != nil {
			return e
		}
		inputs = RecoveryNativeInputs{Engine: filepath.Join(w.path, "engine.pwaf"), Logs: filepath.Join(w.path, "history.pwaflogs.age")}
		if err = w.phase(&j, "native_engine"); err != nil {
			return err
		}
		exists, err = w.artifactExists("engine.pwaf")
		if err != nil {
			return err
		}
		if !exists {
			if _, err = exportWAFNativeVerified(ctx, v, password, cfg.Body.EngineJobID, inputs.Engine); err != nil {
				return err
			}
		}
		if err = w.recordArtifact(ctx, &j, "engine.pwaf"); err != nil {
			return err
		}
		if err = w.phase(&j, "native_logs"); err != nil {
			return err
		}
		exists, err = w.artifactExists("history.pwaflogs.age")
		if err != nil {
			return err
		}
		if !exists {
			if _, err = exportWAFNativeLogsVerified(ctx, v, password, inputs.Logs); err != nil {
				return err
			}
		}
		if err = w.recordArtifact(ctx, &j, "history.pwaflogs.age"); err != nil {
			return err
		}
		// Both components are independently authenticated before combining.
		sources, e := openRecoveryNativeSources(ctx, inputs, password, v)
		if e != nil {
			return e
		}
		closeRecoveryNativeSources(sources)
	}
	if err = w.phase(&j, "set"); err != nil {
		return err
	}
	output := filepath.Join(w.path, "full.prset.age")
	exists, err = w.artifactExists("full.prset.age")
	if err != nil {
		return err
	}
	var report RecoverySetReport
	if exists {
		report, err = inspectRecoverySetPassword(ctx, output, password)
	} else {
		report, err = exportRecoveryVerified(ctx, v, data, password, control, output, recoverySetScope, inputs)
	}
	if err != nil {
		return err
	}
	if report.SnapshotSHA256 != b.SHA256 || report.Schema != b.Schema || report.Architecture != b.Arch || (j.Status.NativeWAF && (report.Format != recoverySetNativeFormat || report.NativeWAFComponents != 2)) || (!j.Status.NativeWAF && (report.Format != recoverySetFormat || report.NativeWAFComponents != 0)) {
		return errors.New("completed recovery set source or scope differs")
	}
	if err = w.recordArtifact(ctx, &j, "full.prset.age"); err != nil {
		return err
	}
	if err = w.phase(&j, "verify"); err != nil {
		return err
	}
	// Authentication above consumes all nested members/trailers, including a
	// pre-existing product after interruption. Exact ciphertext identity binds
	// the final receipt; no pre-existing file is overwritten or regenerated.
	j.Status.State, j.Status.Phase, j.Status.Bytes, j.Status.SHA256, j.Status.Format, j.Status.Members, j.Status.Components = "succeeded", "complete", report.CipherBytes, report.CipherSHA256, report.Format, report.Members, report.NativeWAFComponents
	j.Status.Error = ""
	j.Status.UpdatedAt = core.Now()
	return w.save(j)
}
