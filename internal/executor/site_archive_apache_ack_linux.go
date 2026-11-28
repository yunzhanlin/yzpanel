//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
)

// The queue mutex is held. Check only; never reload Apache/Nginx or acquire a
// mutation lock here. Shared writes stay blocked until the complete ACK saves.
func (s *Service) ackApacheArchiveReadOnly(v siteApplyRecord) error {
	t, err := s.siteArchiveTransaction(v.Request)
	if err != nil {
		return err
	}
	if t == nil {
		// A definitive failed preparation can precede the journal. Publication
		// requires that journal, and neither an archive path nor an uncertain
		// private stage is allowed to masquerade as a pre-write rejection.
		if v.State != "failed" || !v.Result.Restored || v.Result.Status != v.Request.Site.Status {
			return errors.New("Apache 归档确认缺少原持久快照")
		}
		t = &siteArchiveTransition{s: s, record: siteArchiveRecord{Request: v.Request}}
		for _, path := range []string{t.archivedConfig(), t.archivedDirectory(), t.apacheStageDir()} {
			if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
				return errors.Join(e, errors.New("Apache 归档准备存在未知资料，保留确认保护"))
			}
		}
		if e := ownedRuntimePath(t.directory(), true); e != nil {
			return e
		}
		if e := ownedRuntimePath(t.config(), false); e != nil {
			return e
		}
		data, e := workerSnapshotBytes(filepath.Join(t.directory(), ".panel-site.json"), false)
		if e != nil {
			return e
		}
		var marker map[string]string
		if json.Unmarshal(data.Data, &marker) != nil || marker["id"] != v.SiteID || marker["domain"] != v.Request.Site.Domain {
			return errors.New("Apache 归档失败前的原网站归属未核对")
		}
		return nil
	}
	if t.record.Apache == nil || t.record.ApacheCleanup != "" {
		return errors.New("Apache 归档确认的交换快照已变化")
	}
	ctx := context.Background()
	if v.State == "succeeded" && v.Error == "" && !v.Result.Restored && v.Result.Status == "archived" && t.record.Phase == "committed" && reflect.DeepEqual(t.record.Result, v.Result) {
		return errors.Join(t.verifyArchivedReadOnly(ctx), t.verifyApacheTarget(ctx))
	}
	if v.State == "failed" && v.Error != "" && v.Result.Restored && v.Result.Status == v.Request.Site.Status && t.record.Phase == "restored" {
		if e := t.verifyFiles(false); e != nil {
			return e
		}
		if e := t.checkBinding(false); e != nil {
			return e
		}
		if e := t.checkApacheSnapshot(); e != nil {
			return e
		}
		id, e := archiveIdentity(s.Config.ApacheSiteConfig, false)
		if e != nil || id != t.record.Apache.OriginalIdentity {
			return errors.Join(e, errors.New("Apache 补偿的原配置未恢复"))
		}
		active, e := s.systemdUnitState(ctx, "is-active", "panel-apache")
		if e != nil || active != t.record.Apache.Active {
			return errors.Join(e, errors.New("Apache 补偿活动状态未恢复"))
		}
		enabled, e := s.systemdUnitState(ctx, "is-enabled", "panel-apache")
		if e != nil || enabled != t.record.Apache.Enabled {
			return errors.Join(e, errors.New("Apache 补偿自启状态未恢复"))
		}
		if v.Request.Site.PHPVersionID != "" {
			intent, e := s.poolIntent(ctx, v.Request.Site)
			if e != nil || intent != (phpPoolIntent{t.record.PoolActive, t.record.PoolEnabled}) {
				return errors.Join(e, errors.New("PHP 原池意图未恢复"))
			}
		}
		return nil
	}
	return errors.New("Apache 归档终态与完整回执不匹配，保留确认保护")
}
