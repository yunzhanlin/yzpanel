//go:build linux

package executor

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
)

// Checking only the leaf follows symlinked parents. Ancestors must all be
// ordinary directories; the managed leaf must also keep executor ownership.
// World-writable system temporary parents remain usable by isolated tests.
func archiveOwnedDirectoryAncestors(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("Apache 归档目录必须是绝对规范路径")
	}
	for parent := path; ; parent = filepath.Dir(parent) {
		if err := ordinary(parent, true); err != nil {
			return err
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	return ownedRuntimePath(path, true)
}

// Missing paths are allowed only after a durable pruning intention, or during
// cleanup of an exclusively created preparation directory without a journal.
// No recursive deletion and no inspection of the current shared config: it may
// legitimately have changed after the original operation was acknowledged.
func (t *siteArchiveTransition) inspectApacheStage(stageID, fileID archiveFileIdentity, data []byte, mode uint32, allowMissing bool) (bool, bool, error) {
	parent := filepath.Dir(t.apacheStageDir())
	if err := archiveOwnedDirectoryAncestors(parent); err != nil {
		return false, false, err
	}
	if err := archivePrivateDirectory(parent); err != nil {
		return false, false, err
	}
	actual, err := archiveIdentity(t.apacheStageDir(), true)
	if errors.Is(err, os.ErrNotExist) && allowMissing {
		return false, false, nil
	}
	if err != nil || stageID.Inode == 0 || actual != stageID {
		return false, false, errors.Join(err, errors.New("Apache 交换目录已被替换，保留现场"))
	}
	if err = archivePrivateDirectory(t.apacheStageDir()); err != nil {
		return false, false, err
	}
	entries, err := os.ReadDir(t.apacheStageDir())
	if err != nil {
		return false, false, err
	}
	if len(entries) == 0 && allowMissing {
		return false, true, nil
	}
	if len(entries) != 1 || entries[0].Name() != "exchange.conf" {
		return false, true, errors.New("Apache 交换目录包含未知资料或缺少已知文件，保留现场")
	}
	if err = ownedRuntimePath(t.apacheStageFile(), false); err != nil {
		return false, true, err
	}
	actual, err = archiveIdentity(t.apacheStageFile(), false)
	if err != nil || fileID.Inode == 0 || actual != fileID {
		return false, true, errors.Join(err, errors.New("Apache 历史交换文件被外部替换"))
	}
	st, err := os.Lstat(t.apacheStageFile())
	if err != nil || uint32(st.Mode().Perm()) != mode {
		return false, true, errors.Join(err, errors.New("Apache 历史交换文件权限已变化"))
	}
	got, err := workerSnapshotBytes(t.apacheStageFile(), false)
	if err != nil || !bytes.Equal(got.Data, data) {
		return false, true, errors.Join(err, errors.New("Apache 历史交换文件内容已变化"))
	}
	return true, true, nil
}

func (t *siteArchiveTransition) removeApacheStageFiles(stageID, fileID archiveFileIdentity, data []byte, mode uint32, allowMissing bool) error {
	file, dir, err := t.inspectApacheStage(stageID, fileID, data, mode, allowMissing)
	if err != nil {
		return err
	}
	if file {
		if err = os.Remove(t.apacheStageFile()); err != nil {
			return err
		}
		if err = archiveSyncDir(t.apacheStageDir()); err != nil {
			return err
		}
	}
	if dir {
		// Remove fails on nonempty directories. Never consume a newly added
		// unrelated file in an attempt to make cleanup succeed.
		if err = os.Remove(t.apacheStageDir()); err != nil {
			return err
		}
	}
	return archiveSyncDir(filepath.Dir(t.apacheStageDir()))
}

func (t *siteArchiveTransition) discardPreparedApacheStage() error {
	v := t.record.Apache
	if v == nil {
		return nil
	}
	return t.removeApacheStageFiles(v.StageIdentity, v.CandidateIdentity, v.Candidate, v.Mode, true)
}

// The queue's existing pruning caller admits only durable acknowledged terminal
// receipts. Store progress before unlinking so an interrupted prune can repeat
// from disk; retained website evidence has a separate, unchanged digest.
func (t *siteArchiveTransition) pruneApacheStage() error {
	v := t.record.Apache
	if v == nil {
		return nil
	}
	if !t.validApacheSnapshot() || !archiveApacheSnapshotShape(t.record) || t.record.SHA != archiveSnapshotHash(t.record) || t.record.Phase != "committed" && t.record.Phase != "restored" {
		return errors.New("不能清理未决或损坏的 Apache 交换快照")
	}
	id, data := v.OriginalIdentity, v.Original
	if t.record.Phase == "restored" {
		id, data = v.CandidateIdentity, v.Candidate
	}
	if t.record.ApacheCleanup == "removed" {
		_, dir, err := t.inspectApacheStage(v.StageIdentity, id, data, v.Mode, true)
		if err != nil || dir {
			return errors.Join(err, errors.New("已清理交换目录再次出现，保留未知资料"))
		}
		return nil
	}
	if t.record.ApacheCleanup == "" {
		if _, _, err := t.inspectApacheStage(v.StageIdentity, id, data, v.Mode, false); err != nil {
			return err
		}
		t.record.ApacheCleanup = "removing"
		if err := t.phase(t.record.Phase); err != nil {
			return err
		}
	}
	if err := t.removeApacheStageFiles(v.StageIdentity, id, data, v.Mode, true); err != nil {
		return err
	}
	t.record.ApacheCleanup = "removed"
	return t.phase(t.record.Phase)
}
