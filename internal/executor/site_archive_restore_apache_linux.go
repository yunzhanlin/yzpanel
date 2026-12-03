//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
)

// The old archive proves only the original target. Ordinary restoration pins
// a new pair of inodes for the current peers and the target's new publication.
// It can never publish the old archive's complete shared configuration.
func (t *siteArchiveRestoreTransition) apache() *siteArchiveTransition {
	v := t.record.Source
	v.Request, v.Apache, v.ApacheCleanup = t.record.Request, t.record.Apache, t.record.ApacheCleanup
	return &siteArchiveTransition{t.s, v}
}

func archiveRestoreApacheShape(v siteArchiveRestoreRecord) bool {
	a := v.Apache
	if v.Request.Site.Settings.WebServer != "apache" {
		return a == nil && v.ApacheCleanup == "" && v.SourceCleanup == ""
	}
	if a == nil || !a.knownFormat() || a.StageIdentity.Inode == 0 || a.OriginalIdentity.Inode == 0 || a.CandidateIdentity.Inode == 0 || a.OriginalIdentity == a.CandidateIdentity || a.StageIdentity.Device != a.OriginalIdentity.Device || a.OriginalIdentity.Device != a.CandidateIdentity.Device || len(a.Original) == 0 || len(a.Original) > 1024*1024 || len(a.Candidate) == 0 || len(a.Candidate) > 1024*1024 || a.Mode&0222 != 0200 || a.Mode&0111 != 0 || a.Mode&^uint32(0777) != 0 || a.OriginalCount < 0 || a.CandidateCount < a.OriginalCount || a.CandidateCount-a.OriginalCount > 1 || a.OriginalCount == 0 && a.Active || a.CandidateCount == 0 && (a.RestoreActive || a.RestoreEnabled) || a.OriginalCount > 0 && (a.RestoreActive != a.Active || a.RestoreEnabled != a.Enabled) {
		return false
	}
	r, ok := runtimecatalog.Find(a.ReleaseID)
	if !ok || r.Family != "apache" || v.Source.Apache == nil || a.ReleaseID != v.Source.Apache.ReleaseID {
		return false
	}
	return a.OriginalCount > 0 || a.CandidateCount == 0 || a.RestoreActive == v.Source.Apache.Active && a.RestoreEnabled == v.Source.Apache.Enabled
}

// Cleanup can have removed the stage file after Core ACK. The live inode is
// still protected by this restore's journal until finalization, so rechecking
// its exact identity, bytes, mode and service intent remains possible.
func (t *siteArchiveRestoreTransition) verifyApacheCurrent(ctx context.Context, candidate bool) error {
	if t.record.Apache == nil {
		return nil
	}
	a := t.apache()
	if !a.validApacheSnapshot() {
		return errors.New("当前 Apache 恢复快照损坏")
	}
	if err := archiveOwnedDirectoryAncestors(filepath.Dir(t.s.Config.ApacheSiteConfig)); err != nil {
		return err
	}
	if err := a.checkApacheDirectories(); err != nil {
		return err
	}
	v := t.record.Apache
	id, data, active, enabled := v.OriginalIdentity, v.Original, v.Active, v.Enabled
	if candidate {
		id, data = v.CandidateIdentity, v.Candidate
		active, enabled = a.apacheCandidateIntent()
	}
	got, err := archiveIdentity(t.s.Config.ApacheSiteConfig, false)
	if err != nil || got != id {
		return errors.Join(err, errors.New("当前 Apache 配置并非本次恢复的已知文件"))
	}
	st, err := os.Lstat(t.s.Config.ApacheSiteConfig)
	if err != nil || uint32(st.Mode().Perm()) != v.Mode {
		return errors.Join(err, errors.New("当前 Apache 配置权限已变化"))
	}
	if err = ownedRuntimePath(t.s.Config.ApacheSiteConfig, false); err != nil {
		return err
	}
	b, err := workerSnapshotBytes(t.s.Config.ApacheSiteConfig, false)
	if err != nil || !bytes.Equal(b.Data, data) {
		return errors.Join(err, errors.New("当前 Apache 配置内容已变化"))
	}
	actual, err := t.s.systemdUnitState(ctx, "is-active", "panel-apache")
	if err != nil || actual != active {
		return errors.Join(err, errors.New("当前 Apache 活动状态不符恢复意图"))
	}
	actual, err = t.s.systemdUnitState(ctx, "is-enabled", "panel-apache")
	if err != nil || actual != enabled {
		return errors.Join(err, errors.New("当前 Apache 自启状态不符恢复意图"))
	}
	return nil
}

func (t *siteArchiveRestoreTransition) cleanupApacheStages() error {
	if t.record.Apache == nil {
		return nil
	}
	if t.record.Phase != "awaiting_core" && t.record.Phase != "compensated" {
		return errors.New("Apache 恢复未完成完整确认，保留交换资料")
	}
	// A failed restore still needs the original archive for another attempt;
	// discard only this new restore's obsolete candidate in that case.
	items := []bool{false}
	if t.record.Phase == "awaiting_core" {
		items = append(items, true)
	}
	for _, source := range items {
		a, progress := t.apache(), &t.record.ApacheCleanup
		v := t.record.Apache
		id, data := v.OriginalIdentity, v.Original
		if t.record.Phase == "compensated" {
			id, data = v.CandidateIdentity, v.Candidate
		}
		if source {
			a, progress = t.archive(), &t.record.SourceCleanup
			v = a.record.Apache
			id, data = v.OriginalIdentity, v.Original
		}
		allowMissing := *progress != "" || source // ACKed old archives may already have pruned their stage.
		_, dir, err := a.inspectApacheStage(v.StageIdentity, id, data, v.Mode, allowMissing)
		if err != nil || *progress == "removed" && dir {
			return errors.Join(err, errors.New("Apache 恢复交换资料未知或被再次创建，保留保护"))
		}
		if *progress == "removed" {
			continue
		}
		if *progress == "" {
			*progress = "removing"
			if err = t.phase(t.record.Phase); err != nil {
				return err
			}
		}
		if err = a.removeApacheStageFiles(v.StageIdentity, id, data, v.Mode, true); err != nil {
			return err
		}
		*progress = "removed"
		if err = t.phase(t.record.Phase); err != nil {
			return err
		}
	}
	return nil
}
