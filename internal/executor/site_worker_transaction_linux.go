//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type workerFileSnapshot struct {
	Exists bool   `json:"exists"`
	Data   []byte `json:"data,omitempty"`
}
type siteWorkerSnapshot struct {
	Old         core.PHPWorker `json:"old"`
	New         core.PHPWorker `json:"new"`
	OldManifest []byte         `json:"old_manifest"`
	NewManifest []byte         `json:"new_manifest"`
	OldUnit     []byte         `json:"old_unit"`
	NewUnit     []byte         `json:"new_unit"`
}
type siteWorkerTransactionRecord struct {
	ID              string               `json:"id"`
	Request         core.ApplyRequest    `json:"request"`
	OldSite         core.Site            `json:"old_site"`
	OldEnabled      bool                 `json:"old_enabled"`
	Binding         []byte               `json:"binding"`
	Nginx           []byte               `json:"nginx"`
	CandidateNginx  []byte               `json:"candidate_nginx"`
	Apache          workerFileSnapshot   `json:"apache"`
	CandidateApache []byte               `json:"candidate_apache"`
	ApacheEnabled   bool                 `json:"apache_enabled"`
	ApacheActive    bool                 `json:"apache_active"`
	PoolConfig      []byte               `json:"pool_config"`
	PoolManifest    []byte               `json:"pool_manifest"`
	OldPoolEnabled  bool                 `json:"old_pool_enabled"`
	OldPoolActive   bool                 `json:"old_pool_active"`
	Workers         []siteWorkerSnapshot `json:"workers"`
	SHA             string               `json:"snapshot_sha256"`
	Phase           string               `json:"phase"`
	Result          core.ApplyResult     `json:"result"`
	UpdatedAt       string               `json:"updated_at"`
}
type siteWorkerTransition struct {
	s      *Service
	record siteWorkerTransactionRecord
}

func (s *Service) siteWorkerTransactionDir() string {
	return filepath.Join(s.Config.StateDir, "site-worker-transactions")
}
func siteWorkerSnapshotHash(v siteWorkerTransactionRecord) string {
	v.SHA = ""
	v.Phase = ""
	v.UpdatedAt = ""
	v.Result = core.ApplyResult{}
	b, _ := json.Marshal(v)
	return core.Hash(string(b))
}
func workerSnapshotBytes(path string, optional bool) (workerFileSnapshot, error) {
	if e := ordinary(path, false); e != nil {
		if optional && errors.Is(e, os.ErrNotExist) {
			return workerFileSnapshot{}, nil
		}
		return workerFileSnapshot{}, e
	}
	f, e := os.Open(path)
	if e != nil {
		return workerFileSnapshot{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if e != nil {
		return workerFileSnapshot{}, e
	}
	if len(b) > 1024*1024 {
		return workerFileSnapshot{}, errors.New("网站事务文件超出快照上限")
	}
	return workerFileSnapshot{Exists: true, Data: b}, nil
}
func (s *Service) saveSiteWorkerTransaction(v siteWorkerTransactionRecord) error {
	dir := s.siteWorkerTransactionDir()
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := ordinary(dir, true); e != nil {
		return e
	}
	if !core.ValidID(v.ID) || v.SHA != siteWorkerSnapshotHash(v) {
		return errors.New("网站进程快照摘要不匹配")
	}
	v.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > 4*1024*1024 {
		return errors.New("网站进程快照超限")
	}
	return atomicWrite(filepath.Join(dir, v.ID+".json"), b, 0600)
}
func readSiteWorkerTransactions(dir string) ([]siteWorkerTransactionRecord, error) {
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return []siteWorkerTransactionRecord{}, nil
	}
	if e != nil {
		return nil, e
	}
	if e = ordinary(dir, true); e != nil {
		return nil, e
	}
	if len(entries) > 1024 {
		return nil, errors.New("网站进程事务过多")
	}
	out := []siteWorkerTransactionRecord{}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if e = ordinary(path, false); e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".panel-write-") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !core.ValidID(id) || entry.Name() != id+".json" {
			return nil, errors.New("未知网站进程事务记录")
		}
		f, e := os.Open(path)
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(f, 4*1024*1024+1))
		f.Close()
		if e != nil {
			return nil, e
		}
		if len(b) > 4*1024*1024 {
			return nil, errors.New("网站进程快照超限")
		}
		var v siteWorkerTransactionRecord
		if e = json.Unmarshal(b, &v); e != nil {
			return nil, e
		}
		if v.ID != id || v.Request.AttemptID != id || v.OldSite.ID != v.Request.Site.ID || !core.ValidID(v.Request.JobID) || !core.ValidID(v.OldSite.ID) || v.SHA != siteWorkerSnapshotHash(v) || len(v.Workers) == 0 || len(v.Workers) > 16 {
			return nil, errors.New("网站进程事务身份或快照损坏")
		}
		if _, e = time.Parse(time.RFC3339Nano, v.UpdatedAt); e != nil {
			return nil, e
		}
		if e = core.ValidateSiteSettings(v.OldSite.Settings, v.OldSite.Domain, v.OldSite.PHPVersionID); e != nil {
			return nil, e
		}
		if e = core.ValidateSiteSettings(v.Request.Site.Settings, v.Request.Site.Domain, v.Request.Site.PHPVersionID); e != nil {
			return nil, e
		}
		for _, release := range []string{v.OldSite.PHPVersionID, v.Request.Site.PHPVersionID} {
			r, found := runtimecatalog.Find(release)
			if !found || r.Family != "php" {
				return nil, errors.New("快照 PHP 版本无效")
			}
		}
		if v.Phase == "committed" && v.Result.Status != map[bool]string{true: "running", false: "stopped"}[v.Request.Enabled] {
			return nil, errors.New("事务完成收据损坏")
		}
		seen := map[string]bool{}
		for _, w := range v.Workers {
			if !core.ValidID(w.Old.ID) || seen[w.Old.ID] || w.Old.SiteID != v.OldSite.ID || w.New.ID != w.Old.ID || w.New.SiteID != w.Old.SiteID || w.Old.ObservedReleaseID != v.OldSite.PHPVersionID || w.New.ObservedReleaseID != v.Request.Site.PHPVersionID || core.ValidatePHPWorkerSpec(w.Old.PHPWorkerSpec) != nil || !reflect.DeepEqual(w.Old.PHPWorkerSpec, w.New.PHPWorkerSpec) || len(w.OldUnit) == 0 || len(w.NewUnit) == 0 {
				return nil, errors.New("进程快照身份损坏")
			}
			seen[w.Old.ID] = true
			var old, new core.PHPWorker
			if json.Unmarshal(w.OldManifest, &old) != nil || json.Unmarshal(w.NewManifest, &new) != nil || !reflect.DeepEqual(old, w.Old) || !reflect.DeepEqual(new, w.New) || w.New.Enabled != w.Old.Enabled || w.New.SitePaused != (!v.Request.Enabled && w.New.Enabled) {
				return nil, errors.New("进程期望状态损坏")
			}
		}
		switch v.Phase {
		case "prepared", "draining", "publishing", "workers_ready", "committed", "compensating", "restored":
		default:
			return nil, errors.New("网站进程事务阶段损坏")
		}
		out = append(out, v)
	}
	return out, nil
}
func (s *Service) removeSiteWorkerTransaction(id string) error {
	items, e := readSiteWorkerTransactions(s.siteWorkerTransactionDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.ID == id {
			if v.Phase != "committed" && v.Phase != "restored" {
				return errors.New("不能清理未决网站进程快照")
			}
			return os.Remove(filepath.Join(s.siteWorkerTransactionDir(), id+".json"))
		}
	}
	return nil
}
func (t *siteWorkerTransition) phase(phase string) error {
	t.record.Phase = phase
	return t.s.saveSiteWorkerTransaction(t.record)
}
func (s *Service) siteWorkerGlobalGuard(own string) error {
	if e := s.siteArchiveGlobalGuard(own); e != nil {
		return e
	}
	items, e := readSiteWorkerTransactions(s.siteWorkerTransactionDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.ID != own && v.Phase != "committed" && v.Phase != "restored" {
			return errors.New("网站进程事务尚未恢复，保留共享 Web 配置与原进程保护")
		}
	}
	return nil
}
func (s *Service) systemdUnitState(ctx context.Context, action, unit string) (bool, error) {
	out, e := s.Config.Run(ctx, "/usr/bin/systemctl", action, unit)
	out = strings.TrimSpace(out)
	if action == "is-active" {
		if out == "active" && e == nil {
			return true, nil
		}
		if out == "inactive" || out == "failed" || out == "unknown" {
			return false, nil
		}
	} else {
		if out == "enabled" && e == nil {
			return true, nil
		}
		if out == "disabled" || out == "linked" || out == "static" || out == "not-found" || e != nil && strings.Contains(out, "Failed to get unit file state") && strings.Contains(out, "No such file or directory") {
			return false, nil
		}
	}
	return false, fmt.Errorf("无法核对单元 %s %s: %q %v", unit, action, out, e)
}
func (s *Service) workerUnitForSite(ctx context.Context, w core.PHPWorker, site core.Site) ([]byte, error) {
	r, found := runtimecatalog.Find(site.PHPVersionID)
	if !found || r.Family != "php" {
		return nil, errors.New("进程目标 PHP 无效")
	}
	if _, e := LoadRuntime(r.ID); e != nil {
		return nil, e
	}
	script, e := phpWorkerScriptPath(filepath.Join(s.Config.SitesDir, site.ID, "public"), w.Entry)
	if e != nil {
		return nil, e
	}
	ini, e := phpExtensionArgs(ctx, r, site.Settings.PHP)
	if e != nil {
		return nil, e
	}
	for _, pair := range core.PHPIniValues(site.Settings.PHP) {
		ini = append(ini, "-d", pair[0]+"="+pair[1])
	}
	return []byte(phpWorkerUnitContent(w, site, r.CLI(), script, ini)), nil
}
func (s *Service) beginSiteWorkerTransition(ctx context.Context, in core.ApplyRequest, add func(string)) (*siteWorkerTransition, error) {
	if s.Config.SitesDir != "/srv/panel/sites" {
		return nil, nil
	}
	if e := s.siteWorkerGlobalGuard(in.AttemptID); e != nil {
		return nil, e
	}
	workers, e := phpWorkerRecords()
	if e != nil {
		return nil, e
	}
	selected := []core.PHPWorker{}
	for _, w := range workers {
		if w.SiteID == in.Site.ID {
			selected = append(selected, w)
		}
	}
	if len(selected) == 0 {
		return nil, nil
	}
	binding, e := workerSnapshotBytes(filepath.Join(phpConfigRoot, "bindings", in.Site.ID+".json"), false)
	if e != nil {
		return nil, e
	}
	var old core.Site
	if json.Unmarshal(binding.Data, &old) != nil || old.ID != in.Site.ID {
		return nil, errors.New("网站旧 PHP 绑定损坏")
	}
	old.Settings = core.DefaultSiteSettings(old.Settings)
	nginx, e := workerSnapshotBytes(filepath.Join(s.Config.ConfDir, in.Site.ID+".conf"), false)
	if e != nil {
		return nil, e
	}
	enabled := !strings.Contains(string(nginx.Data), "; disabled")
	if enabled == in.Enabled && old.PHPVersionID == in.Site.PHPVersionID && reflect.DeepEqual(old.Settings.PHP, in.Site.Settings.PHP) {
		return nil, nil
	}
	if !core.ValidID(in.AttemptID) || in.Site.PHPVersionID == "" {
		return nil, errors.New("PHP 进程重绑需要持久网站操作和目标 PHP")
	}
	if old.PHPVersionID == "" {
		return nil, errors.New("网站旧 PHP 绑定不存在")
	}

	account, e := user.Lookup(siteUser(old.ID))
	if e != nil || account.Uid == "0" || account.Gid == "0" {
		return nil, errors.New("网站独立用户不匹配")
	}
	v := siteWorkerTransactionRecord{ID: in.AttemptID, Request: in, OldSite: old, OldEnabled: enabled, Binding: binding.Data, Nginx: nginx.Data, Phase: "prepared"}
	content, e := s.renderManagedSiteConfig(ctx, in.Site, filepath.Join(s.Config.SitesDir, in.Site.ID, "public"), in.Enabled)
	if e != nil {
		return nil, e
	}
	v.CandidateNginx = []byte(content)
	if v.Apache, e = workerSnapshotBytes(s.Config.ApacheSiteConfig, true); e != nil {
		return nil, e
	}
	apache, count, e := renderApacheSites(in.Sites, s.Config.SitesDir)
	if e != nil {
		return nil, e
	}
	if count > 0 {
		directory, err := s.apacheSiteLogDirectory()
		if err != nil {
			return nil, err
		}
		apache = renderApacheSiteLogPaths(apache, directory)
	}
	v.CandidateApache = []byte(apache)
	if v.ApacheActive, e = s.systemdUnitState(ctx, "is-active", "panel-apache"); e != nil {
		return nil, e
	}
	if v.ApacheEnabled, e = s.systemdUnitState(ctx, "is-enabled", "panel-apache"); e != nil {
		return nil, e
	}
	cfg, e := workerSnapshotBytes(filepath.Join(phpConfigRoot, poolID(old), "fpm.conf"), false)
	if e != nil {
		return nil, e
	}
	v.PoolConfig = cfg.Data
	manifest, e := workerSnapshotBytes(filepath.Join(phpConfigRoot, poolID(old), "pool.json"), false)
	if e != nil {
		return nil, e
	}
	v.PoolManifest = manifest.Data
	if v.OldPoolEnabled, e = s.systemdUnitState(ctx, "is-enabled", poolUnit(old)); e != nil {
		return nil, e
	}
	if v.OldPoolActive, e = s.systemdUnitState(ctx, "is-active", poolUnit(old)); e != nil {
		return nil, e
	}
	for _, w := range selected {
		if w.ObservedReleaseID != old.PHPVersionID || w.SitePaused != (!enabled && w.Enabled) {
			return nil, errors.New("进程与旧网站绑定或暂停状态不一致")
		}
		raw, e := workerSnapshotBytes(filepath.Join(phpWorkerDirectory(w.ID), "instance.json"), false)
		if e != nil {
			return nil, e
		}
		unit, e := workerSnapshotBytes(phpWorkerUnitPath(w.ID), false)
		if e != nil {
			return nil, e
		}
		expected, e := s.workerUnitForSite(ctx, w, old)
		if e != nil {
			return nil, e
		}
		if !bytes.Equal(expected, unit.Data) {
			return nil, errors.New("旧进程单元已被外部修改")
		}
		boot, e := s.systemdUnitState(ctx, "is-enabled", phpWorkerUnit(w.ID))
		if e != nil {
			return nil, e
		}
		if boot != (w.Enabled && !w.SitePaused) {
			return nil, errors.New("进程开机状态与用户期望不一致")
		}
		if w.Enabled && !w.SitePaused {
			if e = s.boundWorkerReady(ctx, w, old); e != nil {
				return nil, e
			}
		} else if e = s.phpWorkerDrainProof(ctx, w, "/system.slice/"+phpWorkerUnit(w.ID)); e != nil {
			return nil, e
		}
		next := w
		next.ObservedReleaseID = in.Site.PHPVersionID
		next.SitePaused = !in.Enabled && w.Enabled
		next.UpdatedAt = core.Now()
		next.PID = 0
		next.Status = ""
		next.InvocationID = ""
		next.LastError = ""
		candidate, e := s.workerUnitForSite(ctx, next, in.Site)
		if e != nil {
			return nil, e
		}
		newRaw, _ := json.Marshal(next)
		v.Workers = append(v.Workers, siteWorkerSnapshot{Old: w, New: next, OldManifest: raw.Data, NewManifest: newRaw, OldUnit: unit.Data, NewUnit: candidate})
	}
	v.SHA = siteWorkerSnapshotHash(v)
	if e = s.saveSiteWorkerTransaction(v); e != nil {
		return nil, e
	}
	t := &siteWorkerTransition{s: s, record: v}
	if e = s.verifyWorkerSite(ctx, old, enabled, in.AttemptID+"-old"); e != nil {
		return t, fmt.Errorf("原网站无法核对，尚未停止进程: %w", e)
	}
	if e = t.phase("draining"); e != nil {
		return t, e
	}
	for _, w := range v.Workers {
		if e = s.stopPHPWorker(ctx, w.Old); e != nil {
			return t, fmt.Errorf("旧进程排空失败: %w", e)
		}
	}
	add(fmt.Sprintf("持久保存网站与 %d 个进程旧状态，确认整个控制组已排空", len(v.Workers)))
	return t, t.phase("publishing")
}
func (t *siteWorkerTransition) publish(ctx context.Context) error {
	for _, w := range t.record.Workers {
		if e := atomicWrite(phpWorkerUnitPath(w.New.ID), w.NewUnit, 0600); e != nil {
			return e
		}
		if e := atomicWrite(filepath.Join(phpWorkerDirectory(w.New.ID), "instance.json"), w.NewManifest, 0600); e != nil {
			return e
		}
		if w.New.Enabled && !w.New.SitePaused {
			_, _ = t.s.Config.Run(ctx, "/usr/bin/systemctl", "reset-failed", phpWorkerUnit(w.New.ID))
			if _, e := t.s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", phpWorkerUnitPath(w.New.ID)); e != nil {
				return e
			}
			if e := t.s.boundWorkerReady(ctx, w.New, t.record.Request.Site); e != nil {
				return e
			}
		}
	}
	return t.phase("workers_ready")
}
func (t *siteWorkerTransition) finish(success bool, result *core.ApplyResult) error {
	if success {
		if e := t.verifyTarget(context.Background()); e != nil {
			restoreErr := t.restore(context.Background())
			result.Restored = restoreErr == nil
			return errors.Join(fmt.Errorf("重绑提交核对失败: %w", e), restoreErr)
		}
		result.Restored = false
		t.record.Result = *result
		return t.phase("committed")
	}
	e := t.restore(context.Background())
	result.Restored = e == nil
	if e == nil {
		result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: "已核对旧网站、PHP 绑定及用户期望的原进程，事务回退完成"})
	}
	return e
}
func allowedSnapshotFile(path string, old, candidate workerFileSnapshot) error {
	actual, e := workerSnapshotBytes(path, true)
	if e != nil {
		return e
	}
	if actual.Exists == old.Exists && bytes.Equal(actual.Data, old.Data) || actual.Exists == candidate.Exists && bytes.Equal(actual.Data, candidate.Data) {
		return nil
	}
	return fmt.Errorf("事务期间文件发生外部变化，拒绝覆盖: %s", path)
}
func restoreSnapshotFile(path string, v workerFileSnapshot, mode os.FileMode) error {
	if e := ordinary(path, false); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if v.Exists {
		return atomicWrite(path, v.Data, mode)
	}
	e := os.Remove(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	return e
}

// Older snapshots saved the base renderer before Apply appended managed WAF
// directives. Recover those records only when the saved candidate is exactly
// that base renderer and today's saved WAF policy reproduces the complete old
// snapshot. Never learn expected bytes from the live file or rewrite its hash.
func (s *Service) siteWorkerCandidateNginx(ctx context.Context, v siteWorkerTransactionRecord) ([]byte, error) {
	public := filepath.Join(s.Config.SitesDir, v.Request.Site.ID, "public")
	base, err := renderSiteConfig(v.Request.Site, public)
	if err != nil {
		return nil, err
	}
	if !v.Request.Enabled {
		base = fmt.Sprintf("# managed by panel; site=%s; disabled\n", v.Request.Site.ID)
	}
	if !bytes.Equal(v.CandidateNginx, []byte(base)) {
		return v.CandidateNginx, nil // Already records the complete published bytes.
	}
	managed, err := s.renderManagedSiteConfig(ctx, v.Request.Site, public, v.Request.Enabled)
	if err != nil {
		return nil, err
	}
	if managed == base {
		return v.CandidateNginx, nil
	}
	old, err := s.renderManagedSiteConfig(ctx, v.OldSite, filepath.Join(s.Config.SitesDir, v.OldSite.ID, "public"), v.OldEnabled)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal([]byte(old), v.Nginx) {
		return nil, errors.New("旧网站快照与当前受管防火墙配置不匹配，保留原事务核对")
	}
	return []byte(managed), nil
}

func (t *siteWorkerTransition) restore(ctx context.Context) error {
	s, v := t.s, t.record
	if e := t.phase("compensating"); e != nil {
		return e
	}
	nginx := filepath.Join(s.Config.ConfDir, v.OldSite.ID+".conf")
	candidate, e := s.siteWorkerCandidateNginx(ctx, v)
	if e != nil {
		return e
	}
	if e := allowedSnapshotFile(nginx, workerFileSnapshot{true, v.Nginx}, workerFileSnapshot{true, candidate}); e != nil {
		return e
	}
	apacheCandidate := v.Apache
	if len(v.CandidateApache) > 0 {
		apacheCandidate = workerFileSnapshot{true, v.CandidateApache}
	}
	if e := allowedSnapshotFile(s.Config.ApacheSiteConfig, v.Apache, apacheCandidate); e != nil {
		return e
	}
	target := v.Request.Site
	target.RuntimeInstanceID = core.PHPInstanceID(target)
	binding, _ := json.Marshal(target)
	bindingPath := filepath.Join(phpConfigRoot, "bindings", v.OldSite.ID+".json")
	if e := allowedSnapshotFile(bindingPath, workerFileSnapshot{true, v.Binding}, workerFileSnapshot{true, binding}); e != nil {
		return e
	}
	for _, w := range v.Workers {
		if e := allowedSnapshotFile(phpWorkerUnitPath(w.Old.ID), workerFileSnapshot{true, w.OldUnit}, workerFileSnapshot{true, w.NewUnit}); e != nil {
			return e
		}
		if e := allowedSnapshotFile(filepath.Join(phpWorkerDirectory(w.Old.ID), "instance.json"), workerFileSnapshot{true, w.OldManifest}, workerFileSnapshot{true, w.NewManifest}); e != nil {
			return e
		}
	}
	for _, file := range []struct {
		path string
		data []byte
	}{
		{filepath.Join(phpConfigRoot, poolID(v.OldSite), "fpm.conf"), v.PoolConfig},
		{filepath.Join(phpConfigRoot, poolID(v.OldSite), "pool.json"), v.PoolManifest},
	} {
		if e := allowedSnapshotFile(file.path, workerFileSnapshot{true, file.data}, workerFileSnapshot{true, file.data}); e != nil {
			return e
		}
	}
	for _, w := range v.Workers {
		if e := s.stopPHPWorker(ctx, w.New); e != nil {
			return fmt.Errorf("回退前目标控制组无法排空: %w", e)
		}
	}
	if poolID(v.OldSite) != poolID(v.Request.Site) {
		if e := s.retirePHPPool(ctx, v.Request.Site); e != nil {
			return e
		}
	}
	for _, file := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{nginx, v.Nginx, 0644}, {bindingPath, v.Binding, 0600},
		{filepath.Join(phpConfigRoot, poolID(v.OldSite), "fpm.conf"), v.PoolConfig, 0640},
		{filepath.Join(phpConfigRoot, poolID(v.OldSite), "pool.json"), v.PoolManifest, 0600},
	} {
		if e := restoreSnapshotFile(file.path, workerFileSnapshot{true, file.data}, file.mode); e != nil {
			return e
		}
	}
	if e := restoreSnapshotFile(s.Config.ApacheSiteConfig, v.Apache, 0644); e != nil {
		return e
	}
	if e := s.restorePHPPool(ctx, v.OldSite, phpPoolIntent{active: v.OldPoolActive, enabled: v.OldPoolEnabled}); e != nil {
		return e
	}
	bin, e := s.nginxBinary()
	if e != nil {
		return e
	}
	if _, e = s.Config.Run(ctx, bin, "-t"); e != nil {
		return e
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "nginx"); e != nil {
		return e
	}
	boot := "disable"
	if v.ApacheEnabled {
		boot = "enable"
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", boot, "panel-apache"); e != nil {
		return e
	}
	active := "stop"
	if v.ApacheActive {
		active = "restart"
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", active, "panel-apache"); e != nil {
		return e
	}
	for _, w := range v.Workers {
		if e = atomicWrite(phpWorkerUnitPath(w.Old.ID), w.OldUnit, 0600); e != nil {
			return e
		}
		if e = atomicWrite(filepath.Join(phpWorkerDirectory(w.Old.ID), "instance.json"), w.OldManifest, 0600); e != nil {
			return e
		}
		if w.Old.Enabled && !w.Old.SitePaused {
			_, _ = s.Config.Run(ctx, "/usr/bin/systemctl", "reset-failed", phpWorkerUnit(w.Old.ID))
			if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", phpWorkerUnitPath(w.Old.ID)); e != nil {
				return e
			}
			if e = s.boundWorkerReady(ctx, w.Old, v.OldSite); e != nil {
				return e
			}
		} else if e = s.phpWorkerDrainProof(ctx, w.Old, "/system.slice/"+phpWorkerUnit(w.Old.ID)); e != nil {
			return e
		}
	}
	if e = s.verifyWorkerSite(ctx, v.OldSite, v.OldEnabled, v.ID+"-old"); e != nil {
		return e
	}
	if e = t.cleanProbes(); e != nil {
		return e
	}
	return t.phase("restored")
}
func (s *Service) boundWorkerReady(ctx context.Context, w core.PHPWorker, site core.Site) error {
	if e := s.phpWorkerReady(ctx, w); e != nil {
		return e
	}
	current := s.inspectPHPWorker(ctx, w)
	r, ok := runtimecatalog.Find(w.ObservedReleaseID)
	if !ok {
		return errors.New("进程版本无效")
	}
	exe, e := os.Readlink(filepath.Join("/proc", strconv.Itoa(current.PID), "exe"))
	if e != nil || exe != r.CLI() {
		return errors.New("实际 PHP 进程可执行版本不匹配")
	}
	account, e := user.Lookup(siteUser(site.ID))
	if e != nil {
		return e
	}
	status, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(current.PID), "status"))
	if e != nil {
		return e
	}
	uidOK := false
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			values := strings.Fields(line)
			uidOK = len(values) == 5
			for _, v := range values[1:] {
				uidOK = uidOK && v == account.Uid
			}
		}
	}
	if !uidOK {
		return errors.New("实际 PHP 进程用户不匹配")
	}
	group, stopped, e := s.phpWorkerGroup(ctx, w)
	if e != nil || stopped || group != "/system.slice/"+phpWorkerUnit(w.ID) {
		return errors.New("实际 PHP 控制组不匹配")
	}
	ini, e := phpExtensionArgs(ctx, r, site.Settings.PHP)
	if e != nil {
		return e
	}
	for _, pair := range core.PHPIniValues(site.Settings.PHP) {
		ini = append(ini, "-d", pair[0]+"="+pair[1])
	}
	script, e := phpWorkerScriptPath(filepath.Join(s.Config.SitesDir, site.ID, "public"), w.Entry)
	if e != nil {
		return e
	}
	args := append([]string{r.CLI()}, ini...)
	args = append(args, core.PHPWorkerScriptArguments(script, w.Arguments)...)
	expected := []byte(strings.Join(args, "\x00") + "\x00")
	actual, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(current.PID), "cmdline"))
	if e != nil || !bytes.Equal(expected, actual) {
		return errors.New("实际 PHP 进程参数不匹配")
	}
	return nil
}
func (s *Service) verifyWorkerSite(ctx context.Context, site core.Site, enabled bool, probeID string) error {
	site.Status = "stopped"
	if enabled {
		site.Status = "running"
	}
	if e := waitForSiteIngress(ctx, site, false); e != nil {
		return e
	}
	if !enabled {
		return nil
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if site.Settings.TLS != nil {
		var e error
		client, e = siteHTTPSClient(site, site.Domain)
		if e != nil {
			return e
		}
	}
	defer client.CloseIdleConnections()
	if site.PHPVersionID != "" {
		public := filepath.Join(s.Config.SitesDir, site.ID, "public")
		root, e := websiteRoot(site, public)
		if e != nil {
			return e
		}
		path := filepath.Join(root, "panel-worker-check-"+probeID+".php")
		if e = writeWorkerProbe(path, []byte(phpProbeScript(site))); e != nil {
			return e
		}
		defer os.Remove(path)
		var probeErr error
		for i := 0; i < 20; i++ {
			probeErr = fastCGIProbe(ctx, poolSocket(site), path, phpProbeExpected(site))
			if probeErr == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if probeErr != nil {
			return probeErr
		}
	}
	_, e := verifySiteHomepage(ctx, client, site, false)
	return e
}
func (s *Service) recoverSiteWorkerOperation(in core.ApplyRequest) (core.ApplyResult, error, bool) {
	items, e := readSiteWorkerTransactions(s.siteWorkerTransactionDir())
	if e != nil {
		return core.ApplyResult{}, e, true
	}
	for _, v := range items {
		if v.ID == in.AttemptID {
			normalized := in
			normalized.Site.Settings = core.DefaultSiteSettings(normalized.Site.Settings)
			if siteApplyHash(normalized) != siteApplyHash(v.Request) {
				return core.ApplyResult{}, errors.New("恢复请求与网站进程快照不匹配"), true
			}
			// The same cross-process lock protects the standalone Nginx rollback.
			// Take it before mu, as all other shared Web writers do. Recovery is
			// allowed to resolve its site snapshot while Nginx remains pending.
			web, e := nginxLockContext(context.Background(), s.Config.StateDir)
			if e != nil {
				return core.ApplyResult{}, e, true
			}
			defer web.Close()
			s.mu.Lock()
			defer s.mu.Unlock()
			unlock, e := s.lockRuntimeUse()
			if e != nil {
				return core.ApplyResult{}, e, true
			}
			defer unlock()
			releaseFiles := s.lockSiteWorkerFiles(v.OldSite.ID)
			defer releaseFiles()
			t := &siteWorkerTransition{s: s, record: v}
			if v.Phase == "committed" {
				if e = t.verifyTarget(context.Background()); e == nil {
					return v.Result, nil, true
				}
			}
			result := core.ApplyResult{Status: "needs_attention", Restored: false}
			if e = t.restore(context.Background()); e != nil {
				return result, e, true
			}
			result.Restored = true
			result.Status = "stopped"
			if v.OldEnabled {
				result.Status = "running"
			}
			result.Steps = []core.Step{{Time: core.Now(), Message: "执行器中断后已恢复旧网站、绑定和原进程期望状态"}}
			return result, errors.New("执行器中断了网站重绑；旧网站和进程已恢复，可明确重试"), true
		}
	}
	return core.ApplyResult{}, nil, false
}

func (s *Service) lockSiteWorkerFiles(id string) func() {
	m := fileMutex(id)
	m.Lock()
	return m.Unlock
}
func (s *Service) siteWorkerRecoveryPending(in core.ApplyRequest) (bool, error) {
	items, e := readSiteWorkerTransactions(s.siteWorkerTransactionDir())
	if e != nil {
		return false, e
	}
	for _, v := range items {
		if v.ID == in.AttemptID {
			normalized := in
			normalized.Site.Settings = core.DefaultSiteSettings(normalized.Site.Settings)
			if siteApplyHash(normalized) != siteApplyHash(v.Request) {
				return false, errors.New("网站恢复请求不匹配")
			}
			return true, nil
		}
	}
	return false, nil
}
func writeWorkerProbe(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if errors.Is(e, os.ErrExist) {
		existing, e := workerSnapshotBytes(path, false)
		if e != nil {
			return e
		}
		if !bytes.Equal(existing.Data, data) {
			return errors.New("事务探针路径已有未知文件")
		}
		return nil
	}
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if e == nil {
		e = f.Chmod(0644)
	}
	ce := f.Close()
	return errors.Join(e, ce)
}
func (t *siteWorkerTransition) cleanProbes() error {
	for _, v := range []struct {
		site core.Site
		name string
	}{
		{t.record.OldSite, "panel-worker-check-" + t.record.ID + "-old.php"},
		{t.record.Request.Site, "panel-worker-check-" + t.record.ID + "-new.php"},
		{t.record.Request.Site, "panel-check-" + t.record.ID + ".php"},
	} {
		root, e := websiteRoot(v.site, filepath.Join(t.s.Config.SitesDir, v.site.ID, "public"))
		if e != nil {
			return e
		}
		path := filepath.Join(root, v.name)
		actual, e := workerSnapshotBytes(path, true)
		if e != nil {
			return e
		}
		if actual.Exists {
			if !bytes.Equal(actual.Data, []byte(phpProbeScript(v.site))) {
				return errors.New("事务探针已被外部修改，保留核对")
			}
			if e = os.Remove(path); e != nil {
				return e
			}
		}
	}
	return nil
}
func (t *siteWorkerTransition) verifyTarget(ctx context.Context) error {
	s, v := t.s, t.record
	candidate, e := s.siteWorkerCandidateNginx(ctx, v)
	if e != nil {
		return e
	}
	if e := allowedSnapshotFile(filepath.Join(s.Config.ConfDir, v.Request.Site.ID+".conf"), workerFileSnapshot{true, candidate}, workerFileSnapshot{true, candidate}); e != nil {
		return e
	}
	target := v.Request.Site
	target.RuntimeInstanceID = core.PHPInstanceID(target)
	binding, _ := json.Marshal(target)
	if e := allowedSnapshotFile(filepath.Join(phpConfigRoot, "bindings", target.ID+".json"), workerFileSnapshot{true, binding}, workerFileSnapshot{true, binding}); e != nil {
		return e
	}
	for _, w := range v.Workers {
		if e := allowedSnapshotFile(phpWorkerUnitPath(w.New.ID), workerFileSnapshot{true, w.NewUnit}, workerFileSnapshot{true, w.NewUnit}); e != nil {
			return e
		}
		if e := allowedSnapshotFile(filepath.Join(phpWorkerDirectory(w.New.ID), "instance.json"), workerFileSnapshot{true, w.NewManifest}, workerFileSnapshot{true, w.NewManifest}); e != nil {
			return e
		}
		boot, e := s.systemdUnitState(ctx, "is-enabled", phpWorkerUnit(w.New.ID))
		if e != nil || boot != (w.New.Enabled && !w.New.SitePaused) {
			return errors.Join(errors.New("目标进程开机状态不匹配"), e)
		}
		if w.New.Enabled && !w.New.SitePaused {
			if e = s.boundWorkerReady(ctx, w.New, target); e != nil {
				return e
			}
		} else if e = s.phpWorkerDrainProof(ctx, w.New, "/system.slice/"+phpWorkerUnit(w.New.ID)); e != nil {
			return e
		}
	}
	if poolID(v.OldSite) != poolID(target) {
		active, e := s.systemdUnitState(ctx, "is-active", poolUnit(v.OldSite))
		if e != nil || active {
			return errors.Join(errors.New("旧 PHP 池尚未退出"), e)
		}
	}
	if e := s.verifyWorkerSite(ctx, target, v.Request.Enabled, v.ID+"-new"); e != nil {
		return e
	}
	return t.cleanProbes()
}
