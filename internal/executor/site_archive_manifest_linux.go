//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
)

func (s *Service) siteArchiveManifestDir() string {
	return filepath.Join(s.Config.StateDir, "site-archive-manifests")
}

func (t *siteArchiveTransition) manifestRetainedResult() core.ApplyResult {
	const message = "长期恢复清单已保存，网站归档完成，原文件与 PHP 恢复资料已保留"
	steps := t.record.Result.Steps
	if len(steps) == 0 || steps[len(steps)-1].Message != message {
		t.record.Result.Steps = append(steps, core.Step{Time: core.Now(), Message: message})
	}
	return t.record.Result
}

// Permanent archive evidence is independent of the bounded operation history.
// Never overwrite a different manifest for the same website.
func (t *siteArchiveTransition) retainManifest() error {
	if (t.record.Phase != "committed" && t.record.Phase != "retaining") || t.record.Result.Status != "archived" || t.record.SHA != archiveSnapshotHash(t.record) {
		return errors.New("只能保留已完成文件移动的归档清单")
	}
	if e := t.verifyFiles(true); e != nil {
		return e
	}
	if e := t.checkBinding(true); e != nil {
		return e
	}
	if exists(t.binding()) {
		return errors.New("生效 PHP 绑定仍存在，不能保留完成归档清单")
	}
	dir := t.s.siteArchiveManifestDir()
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	items, e := readSiteArchiveManifests(dir)
	if e != nil {
		return e
	}
	path := filepath.Join(dir, t.record.Request.Site.ID+".json")
	for _, v := range items {
		if v.Request.Site.ID != t.record.Request.Site.ID {
			continue
		}
		if v.SHA != t.record.SHA {
			return errors.New("网站已有不同的长期归档清单，拒绝覆盖")
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		e = errors.Join(f.Sync(), f.Close())
		return errors.Join(e, archiveSyncDir(dir))
	}
	if len(items) >= 1024 {
		return errors.New("长期归档清单已满，保留原归档和待核对任务")
	}
	v := t.record
	v.Phase = "committed"
	v.ApacheCleanup = ""
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > 4*1024*1024 {
		return errors.New("长期归档清单超限")
	}
	f, e := os.CreateTemp(dir, ".panel-write-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	// Kernel exclusivity protects a target created after the inventory read.
	return archiveRename(tmp, path)
}

func siteArchiveRuntimeReferences(stateDir, release string) ([]core.RuntimeReference, error) {
	out := []core.RuntimeReference{}
	restores, e := siteArchiveRestoreRuntimeReferences(stateDir, release)
	if e != nil {
		return nil, e
	}
	out = append(out, restores...)
	retained, e := readSiteArchiveManifests(filepath.Join(stateDir, "site-archive-manifests"))
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	for _, v := range retained {
		if v.Request.Site.PHPVersionID == release {
			seen[v.Request.AttemptID] = true
			out = append(out, core.RuntimeReference{Kind: "site_archive", ID: v.Request.Site.ID, Name: v.Request.Site.Name + " · 保留归档与 PHP 恢复元数据", State: "archived"})
		} else if v.Apache != nil && v.Apache.ReleaseID == release {
			seen[v.Request.AttemptID] = true
			out = append(out, core.RuntimeReference{Kind: "site_archive", ID: v.Request.Site.ID, Name: v.Request.Site.Name + " · 保留归档与 Apache 恢复元数据", State: "archived"})
		}
	}
	transactions, e := readSiteArchiveTransactions(filepath.Join(stateDir, "site-archive-transactions"))
	if e != nil {
		return nil, e
	}
	for _, v := range transactions {
		if v.Request.Site.PHPVersionID == release && v.Phase != "restored" && !seen[v.Request.AttemptID] {
			out = append(out, core.RuntimeReference{Kind: "site_archive_transaction", ID: v.Request.AttemptID, Name: v.Request.Site.Name + " · 保留归档与 PHP 恢复元数据", State: v.Phase})
		} else if v.Apache != nil && v.Apache.ReleaseID == release && v.Phase != "restored" && !seen[v.Request.AttemptID] {
			out = append(out, core.RuntimeReference{Kind: "site_archive_transaction", ID: v.Request.AttemptID, Name: v.Request.Site.Name + " · 保留归档与 Apache 恢复元数据", State: v.Phase})
		}
	}
	return out, nil
}
