//go:build linux

package executor

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"

	"local/panel/internal/core"
)

// Format 2 is exclusively a full-CRS to shared-CRS WAF upgrade on the same
// Nginx and the same verified engine. It never relaxes format 1's runtime
// switch contract and never creates a second pending WAF journal.
func (s *Service) validateWAFColdGuard(g nginxGuard) error {
	w := g.WAF
	if w == nil || w.Format != 2 || w.SoftwareMode != "" || !core.ValidID(g.JobID) || g.OldID != g.NewID || nginxGuardReleaseBinary(g.OldID) == "" || w.Files.Format != 2 || w.Files.ID != g.JobID || w.Files.State != "applying" {
		return errors.New("WAF 冷迁移恢复身份或格式异常")
	}
	if w.SoftwareJobID != "" && (!core.ValidID(w.SoftwareJobID) || w.SoftwareJobID == g.JobID) {
		return errors.New("WAF 软件任务与迁移尝试身份不符")
	}
	if err := wafGuardBuildRecordContract(g.State, w.OldEngine); err != nil {
		return err
	}
	if !sameNginxWAFEngine(w.OldEngine, w.NewEngine) || w.OldEngine.NginxBinary != nginxGuardReleaseBinary(g.OldID) || w.OldEngine.NginxReleaseID != "" && w.OldEngine.NginxReleaseID != g.OldID {
		return errors.New("WAF 格式迁移不得改变 Nginx 或原生引擎")
	}
	if err := s.nginxWAFTransactionService().wafTransactionContract(w.Files); err != nil {
		return err
	}
	changes := map[string]wafConfigChange{}
	for _, c := range w.Files.Changes {
		changes[c.Path] = c
	}
	selector, ok := changes[s.systemPath(nginxActiveFile)]
	if !ok || len(w.Files.Changes) == 0 || w.Files.Changes[0].Path != selector.Path || selector.OldExists != selector.NextExists || selector.OldMode != selector.NextMode || !bytes.Equal(selector.OldData, selector.NextData) {
		return errors.New("WAF 格式迁移不得改变原入口选择器")
	}
	if selector.OldExists {
		var selected nginxSelection
		if selector.OldMode != 0600 || decodeNginxGuardObject(selector.OldData, &selected) != nil || selected.ID != g.OldID {
			return errors.New("WAF 冷迁移原入口身份不符")
		}
	} else if g.OldID != "nginx-system" || selector.OldMode != 0 || len(selector.OldData) != 0 || selector.OldOwner != nil || selector.NextOwner != nil {
		return errors.New("WAF 冷迁移隐式入口记录异常")
	}
	manifest, ok := changes[s.softwareManifestPath("nginx-waf")]
	var before, after softwareManifest
	if !ok || !manifest.OldExists || !manifest.NextExists || manifest.OldMode != 0600 || manifest.NextMode != 0600 || decodeNginxGuardObject(manifest.OldData, &before) != nil || decodeNginxGuardObject(manifest.NextData, &after) != nil || before.ID != "nginx-waf" || after.ID != before.ID || before.InstalledAt != after.InstalledAt || !wafSharedRulesVersion(after.Version) || wafSharedRulesVersion(before.Version) && !wafSharedVersionAdvance(before.Version, after.Version) {
		return errors.New("WAF 冷迁移清单不是已知旧格式到共享格式")
	}
	instance, exists := changes[s.wafCountryInstancePath()]
	if core.WAFCountryVersion(after.Version) && (!exists || validateWAFCountryGuardFile(before.Version, after.Version, instance) != nil) {
		return errors.New("冷迁移遗漏或改变原地域实例事务")
	}
	oldCfg, err := core.DecodeWAFConfig(before.Settings)
	if err != nil {
		return err
	}
	nextCfg, err := core.DecodeWAFConfig(after.Settings)
	if err != nil {
		return err
	}
	if oldCfg.Body == nil || nextCfg.Body == nil || activeNginxBodyScopes(oldCfg) == 0 || oldCfg.Body.EngineJobID != w.OldEngine.JobID || nextCfg.Body.EngineJobID != oldCfg.Body.EngineJobID {
		return errors.New("WAF 冷迁移缺少原生防护或改变了引擎绑定")
	}
	main, ok := changes[s.Config.NginxConf]
	if !ok || !main.OldExists || !main.NextExists || main.OldMode != main.NextMode || !bytes.Equal(main.OldData, main.NextData) {
		return errors.New("WAF 格式迁移不得改变 Nginx 主配置")
	}
	expectedMain, err := renderWAFBodyLoader(string(main.OldData), w.OldEngine.JobID, true)
	if err != nil || expectedMain != string(main.OldData) {
		return errors.New("WAF 冷迁移主配置与原引擎不符")
	}
	if wafSharedVersionAdvance(before.Version, after.Version) {
		metadata, err := wafNativeHTTPConfig(oldCfg, before.Version)
		shared, sharedErr := wafSharedBodyPolicyFile(w.OldEngine.JobID)
		if err != nil || sharedErr != nil ||
			!wafUnchangedSharedUpgradeMember(changes[s.systemPath(wafNativeMetadataPath)], metadata) ||
			!wafUnchangedSharedUpgradeMember(changes[s.systemPath(wafSharedBodyPath)], wafClosedHistoryBodyText(g.State, w.OldEngine, shared)) {
			return errors.New("WAF 兼容版更新缺少原共享加载器或基础规则")
		}
	}
	h, v := wafFiles(s)
	allowed := map[string]bool{s.systemPath(nginxActiveFile): true, s.Config.NginxConf: true, s.softwareManifestPath("nginx-waf"): true, s.wafCountryInstancePath(): true, h: true, v: true, s.systemPath(wafNativeMetadataPath): true, s.systemPath(wafSharedBodyPath): true}
	for _, site := range oldCfg.Body.Sites {
		policy, on := core.WAFEffectiveBodyPolicy(oldCfg, site.SiteID)
		if !on {
			continue
		}
		body := s.systemPath("/etc/panel/waf/body.d/" + site.SiteID + ".conf")
		path := filepath.Join(s.Config.ConfDir, site.SiteID+".conf")
		c, ok := changes[path]
		if !ok || !c.OldExists || !c.NextExists || !strings.HasPrefix(string(c.OldData), "# managed by panel; site="+site.SiteID) {
			return errors.New("WAF 冷迁移遗漏原网站配置")
		}
		if _, ok := changes[body]; !ok {
			return errors.New("WAF 冷迁移遗漏原网站请求体规则")
		}
		if wafSharedVersionAdvance(before.Version, after.Version) {
			rules, err := wafBodyPolicyFileVersion(policy, site.SiteID, oldCfg.Body.EngineJobID, before.Version)
			if err != nil || !wafUnchangedSharedUpgradeMember(changes[body], wafClosedHistoryBodyText(g.State, w.OldEngine, rules)) {
				return errors.New("WAF 兼容版更新改变网站的原请求体规则")
			}
		}
		allowed[body], allowed[path] = true, true
	}
	changed := []wafConfigChange{}
	for _, c := range w.Files.Changes {
		if !allowed[c.Path] {
			return errors.New("WAF 冷迁移包含无关配置路径")
		}
		if c.OldExists && c.NextExists && (c.OldMode != c.NextMode || c.OldOwner == nil || c.NextOwner == nil || *c.OldOwner != *c.NextOwner) {
			return errors.New("WAF 冷迁移不得改变原文件权限或归属")
		}
		if c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData) {
			changed = append(changed, c)
		}
	}
	// Both historical and target bytes, unchanged policy, installation identity
	// and the single revision increment are authenticated without live reads.
	return s.verifyWAFVersionUpgradeImages(before, nextCfg, after.Version, changed)
}

func wafUnchangedSharedUpgradeMember(change wafConfigChange, expected string) bool {
	return change.OldExists && change.NextExists && change.OldMode == 0640 && change.NextMode == 0640 &&
		string(change.OldData) == expected && bytes.Equal(change.OldData, change.NextData)
}
