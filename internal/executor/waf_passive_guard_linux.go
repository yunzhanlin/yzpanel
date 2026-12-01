//go:build linux

package executor

import (
	"bytes"
	"errors"
	"local/panel/internal/core"
	"path/filepath"
	"strings"
)

func wafSoftwareGuard(g nginxGuard) bool {
	return g.WAF != nil && (g.WAF.Format == 2 || g.WAF.Format == 3)
}

func wafGuardHasEngine(g nginxGuard) bool {
	return g.WAF != nil && g.WAF.OldEngine.JobID != ""
}

// Format 3 is closed to metadata-only upgrades (no active native scopes), or
// a committed observation of an already-current app. It never changes the
// Nginx selection/engine, nor permits arbitrary old/new file snapshots.
func (s *Service) validateWAFPassiveGuard(g nginxGuard) error {
	w := g.WAF
	if w == nil || w.Format != 3 || !core.ValidID(w.SoftwareJobID) || w.SoftwareJobID == g.JobID || g.OldID != g.NewID || nginxGuardReleaseBinary(g.OldID) == "" || w.Files.Format != 2 || w.Files.ID != g.JobID || w.Files.State != "applying" || w.SoftwareMode != "metadata" && w.SoftwareMode != "noop" {
		return errors.New("WAF 无原生变更的恢复身份或类型无效")
	}
	if err := s.nginxWAFTransactionService().wafTransactionContract(w.Files); err != nil {
		return err
	}
	files := map[string]wafConfigChange{}
	for _, c := range w.Files.Changes {
		files[c.Path] = c
	}
	selector, ok := files[s.systemPath(nginxActiveFile)]
	if !ok || len(w.Files.Changes) == 0 || w.Files.Changes[0].Path != selector.Path || selector.OldExists != selector.NextExists || selector.OldMode != selector.NextMode || !bytes.Equal(selector.OldData, selector.NextData) {
		return errors.New("WAF 软件更新不得改变入口选择器")
	}
	if selector.OldExists {
		var selected nginxSelection
		if selector.OldMode != 0600 || decodeNginxGuardObject(selector.OldData, &selected) != nil || selected.ID != g.OldID {
			return errors.New("WAF 原入口图像无效")
		}
	} else if g.OldID != "nginx-system" || selector.OldMode != 0 || len(selector.OldData) != 0 || selector.OldOwner != nil || selector.NextOwner != nil {
		return errors.New("WAF 隐式入口图像无效")
	}
	manifest, ok := files[s.softwareManifestPath("nginx-waf")]
	var before, after softwareManifest
	if !ok || !manifest.OldExists || !manifest.NextExists || manifest.OldMode != 0600 || manifest.NextMode != 0600 || decodeNginxGuardObject(manifest.OldData, &before) != nil || decodeNginxGuardObject(manifest.NextData, &after) != nil || before.ID != "nginx-waf" || after.ID != before.ID || !wafSharedRulesVersion(after.Version) {
		return errors.New("WAF 软件更新缺少精确清单图像")
	}
	instance, exists := files[s.wafCountryInstancePath()]
	missingHistoricalInstance := !exists && wafGuardPreCountryInstance(g, before.Version, after.Version)
	if core.WAFCountryVersion(after.Version) && !missingHistoricalInstance && (!exists || validateWAFCountryGuardFile(before.Version, after.Version, instance) != nil) {
		return errors.New("WAF 元数据任务遗漏或改变地域安装实例")
	}
	cfg, err := core.DecodeWAFConfig(before.Settings)
	if err != nil || !wafHistoricalVersionValid(before.Version, cfg) {
		return errors.New("WAF 软件更新原策略版本无效")
	}
	next, err := core.DecodeWAFConfig(after.Settings)
	if err != nil {
		return err
	}
	active := activeNginxBodyScopes(cfg)
	if w.SoftwareMode == "metadata" {
		if active != 0 || activeNginxBodyScopes(next) != 0 || wafSharedRulesVersion(before.Version) && !wafSharedVersionAdvance(before.Version, after.Version) {
			return errors.New("无原生范围迁移不能包含生效中的请求体规则")
		}
	} else if g.State != "committed" || !wafSharedRulesVersion(before.Version) || !bytes.Equal(manifest.OldData, manifest.NextData) {
		return errors.New("无操作回执只能记录已经核对的当前版本")
	}
	engineID := ""
	if active > 0 {
		if cfg.Body == nil || cfg.Body.EngineJobID != w.OldEngine.JobID || wafGuardBuildRecordContract(g.State, w.OldEngine) != nil || !sameNginxWAFEngine(w.OldEngine, w.NewEngine) || w.OldEngine.NginxBinary != nginxGuardReleaseBinary(g.OldID) || w.OldEngine.NginxReleaseID != "" && w.OldEngine.NginxReleaseID != g.OldID {
			return errors.New("WAF 无操作回执的原生引擎不符")
		}
		engineID = cfg.Body.EngineJobID
	} else if !sameNginxWAFEngine(w.OldEngine, wafEngineBuildRecord{}) || !sameNginxWAFEngine(w.NewEngine, wafEngineBuildRecord{}) {
		return errors.New("无原生范围的更新不得伪造引擎绑定")
	}
	main, ok := files[s.Config.NginxConf]
	if !ok || !main.OldExists || !main.NextExists || main.OldMode != main.NextMode || !bytes.Equal(main.OldData, main.NextData) {
		return errors.New("WAF 软件更新不得更改主配置")
	}
	loader, err := renderWAFBodyLoader(string(main.OldData), engineID, active > 0)
	if err != nil || loader != string(main.OldData) {
		return errors.New("WAF 软件更新原模块加载不符")
	}
	h, v := wafFiles(s)
	http, server := renderWAFPolicyVersion(cfg, before.Version)
	expected := map[string]string{h: http, v: server}
	absent := []string{}
	if active > 0 {
		metadata, err := wafNativeHTTPConfig(cfg, before.Version)
		if err != nil {
			return err
		}
		shared, err := wafSharedBodyPolicyFile(engineID)
		if err != nil {
			return err
		}
		expected[s.systemPath(wafNativeMetadataPath)], expected[s.systemPath(wafSharedBodyPath)] = metadata, wafClosedHistoryBodyText(g.State, w.OldEngine, shared)
		for _, site := range cfg.Body.Sites {
			if policy, on := core.WAFEffectiveBodyPolicy(cfg, site.SiteID); on {
				text, err := wafBodyPolicyFileVersion(policy, site.SiteID, engineID, before.Version)
				if err != nil {
					return err
				}
				expected[s.systemPath("/etc/panel/waf/body.d/"+site.SiteID+".conf")] = wafClosedHistoryBodyText(g.State, w.OldEngine, text)
				if c, exists := files[filepath.Join(s.Config.ConfDir, site.SiteID+".conf")]; !exists || !c.OldExists {
					return errors.New("WAF 无操作回执遗漏原生网站")
				}
			}
		}
	} else {
		absent = append(absent, s.systemPath(wafNativeMetadataPath), s.systemPath(wafSharedBodyPath))
	}
	for path, text := range expected {
		c, ok := files[path]
		if !ok || !c.OldExists || c.OldMode != 0640 || string(c.OldData) != text {
			return errors.New("WAF 软件更新原规则图像不完整或被改写")
		}
	}
	for _, path := range absent {
		if c, ok := files[path]; !ok || c.OldExists || c.NextExists || len(c.OldData) != 0 || len(c.NextData) != 0 {
			return errors.New("WAF 软件更新出现未登记的原生加载文件")
		}
	}
	changed := []wafConfigChange{}
	for _, c := range w.Files.Changes {
		if _, ok := expected[c.Path]; !ok && c.Path != manifest.Path && c.Path != main.Path && c.Path != selector.Path && c.Path != s.systemPath(wafNativeMetadataPath) && c.Path != s.systemPath(wafSharedBodyPath) && c.Path != s.wafCountryInstancePath() {
			id := strings.TrimSuffix(filepath.Base(c.Path), ".conf")
			if filepath.Dir(c.Path) != s.Config.ConfDir || !core.ValidID(id) || !c.OldExists || !strings.HasPrefix(string(c.OldData), "# managed by panel; site="+id) {
				return errors.New("WAF 软件更新包含无关路径")
			}
		}
		if c.OldExists && c.NextExists && (c.OldMode != c.NextMode || c.OldOwner == nil || c.NextOwner == nil || *c.OldOwner != *c.NextOwner) {
			return errors.New("WAF 软件更新不得改变权限或归属")
		}
		if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
			changed = append(changed, c)
		}
	}
	if w.SoftwareMode == "noop" {
		if len(changed) != 0 {
			return errors.New("WAF 无操作回执不得包含写入")
		}
		return nil
	}
	return s.verifyWAFVersionUpgradeImages(before, next, after.Version, changed)
}

// Recovery and job observation use the same strict private reader.
func (s *Service) readWAFSoftwareGuard(attempt string) (nginxGuard, error) {
	return readNginxGuardWithService(s, filepath.Join(s.Config.StateDir, "nginx-switches"), attempt)
}

func sameWAFUpgradeOrigin(a, b nginxGuard) bool {
	if a.OldID != b.OldID || a.WAF == nil || b.WAF == nil || a.WAF.SoftwareJobID != b.WAF.SoftwareJobID || a.WAF.Format != b.WAF.Format || a.WAF.SoftwareMode != b.WAF.SoftwareMode || !sameNginxWAFEngine(a.WAF.OldEngine, b.WAF.OldEngine) || len(a.WAF.Files.Changes) != len(b.WAF.Files.Changes) {
		return false
	}
	for i, c := range a.WAF.Files.Changes {
		d := b.WAF.Files.Changes[i]
		if c.Path != d.Path || c.OldExists != d.OldExists || c.OldMode != d.OldMode || !bytes.Equal(c.OldData, d.OldData) || (c.OldOwner == nil) != (d.OldOwner == nil) || c.OldOwner != nil && *c.OldOwner != *d.OldOwner {
			return false
		}
	}
	return true
}
