//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"local/panel/internal/core"
)

// An old disabled URL-CC record may refer to a site already archived by an
// older panel. Preserve that exact inert historical policy on version upgrade;
// never create a website, silently delete the record or activate its rule.
// All other references must still resolve to a regular managed site config.
// Normal policy edits continue to use the stricter prepareWAFSettings path.
func wafHistoricalVersionValid(version string, cfg core.WAFConfig) bool {
	if cfg.Operations != nil && version != core.WAFOperationsVersion {
		return false
	}
	if cfg.BodyLogRetention != nil && !wafRetentionVersion(version) {
		return false
	}
	if cfg.BodyLogRotation != nil && !wafBodyRotationVersion(version) {
		return false
	}
	return wafBodyRotationVersion(version) || version == "2.3.0" || version == "2.2.0" || cfg.TrustedProxy == nil && (version == "2.0.1" && cfg.Body == nil || version == "2.1.0" || version == "2.1.1")
}

func wafLegacyVersion(version string) bool {
	return version != core.WAFVersion && (version == "2.0.1" || version == "2.1.0" || version == "2.1.1" || version == "2.2.0" || version == "2.3.0" || version == "2.4.0" || version == "2.5.0" || version == "2.5.1" || version == "2.5.2")
}

func (s *Service) wafLegacyMigrationReferences(cfg core.WAFConfig) error {
	required, disabledCC := map[string]bool{}, map[string]bool{}
	if cfg.Body != nil {
		for _, site := range cfg.Body.Sites {
			required[site.SiteID] = true
		}
	}
	for _, site := range cfg.Policy.Sites {
		required[site.SiteID] = true
	}
	for _, entries := range cfg.Policy.Lists {
		for _, entry := range entries {
			required[entry.SiteID] = true
		}
	}
	for _, rule := range cfg.Policy.Rules {
		required[rule.SiteID] = true
	}
	for _, rule := range cfg.Policy.CCRules {
		if rule.Enabled {
			required[rule.SiteID] = true
		} else {
			disabledCC[rule.SiteID] = true
		}
	}
	for _, id := range core.WAFScopedSites(cfg) {
		path := filepath.Join(s.Config.ConfDir, id+".conf")
		if err := ordinary(path, false); err != nil {
			if errors.Is(err, os.ErrNotExist) && disabledCC[id] && !required[id] {
				continue
			}
			return errors.New("WAF 历史迁移存在启用中的缺失网站或异常配置路径，未开始写入")
		}
		if err := ownedRuntimePath(path, false); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > wafTransactionBytes || !strings.HasPrefix(string(data), "# managed by panel; site="+id) {
			return errors.New("WAF 历史迁移引用的配置不属于受管网站")
		}
	}
	return nil
}

func (s *Service) upgradeWAFLegacy(ctx context.Context, add func(string)) error {
	if wafSharedRulesVersion(core.WAFVersion) {
		return errors.New("共享规则迁移必须通过原软件任务执行，旧普通迁移入口已关闭")
	}
	nginx, err := s.nginxBinary()
	if err != nil {
		return err
	}
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return err
	}
	defer lock.Close()
	unlock, err := s.lockRuntimeUse()
	if err != nil {
		return err
	}
	defer unlock()
	// Re-check under the same lock used by website and WAF mutations. A
	// queued task must not rely on the health snapshot from job submission.
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if err != nil || !wafLegacyVersion(manifest.Version) {
		return errors.New("WAF 历史迁移版本已变化，请刷新核对")
	}
	status := s.softwareStatusWithWAFLock(ctx, "nginx-waf", lock)
	if !status.Installed || !status.Healthy {
		return errors.New("WAF 旧版实际配置或生效指纹核对失败，未开始迁移")
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return err
	}
	if !wafHistoricalVersionValid(manifest.Version, cfg) {
		return errors.New("WAF 历史版本或请求体来源不可验证")
	}
	if err := s.wafLegacyMigrationReferences(cfg); err != nil {
		return err
	}
	cfg.Policy.Revision++
	return s.applyWAFTransactionChecked(ctx, cfg, false, nginx, core.WAFVersion, add, &manifest)
}

// Bind every old byte in the final transaction to the independently verified
// old render, not merely to whatever happened to be on disk at plan time.
// Metadata includes, manifest and exact server-scoped CC mode blocks may
// change. The latter never rewrite document roots, PHP, TLS or body policies.
// A concurrent external edit is rejected before creating backups or replacing
// any active file.
func (s *Service) verifyWAFLegacyUpgradePlan(manifest softwareManifest, cfg core.WAFConfig, changes []wafConfigChange) error {
	return s.verifyWAFVersionUpgradePlan(manifest, cfg, core.WAFVersion, changes)
}

func (s *Service) verifyWAFVersionUpgradePlan(manifest softwareManifest, cfg core.WAFConfig, targetVersion string, changes []wafConfigChange) error {
	old, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return err
	}
	if err := s.wafLegacyMigrationReferences(old); err != nil {
		return err
	}
	return s.verifyWAFVersionUpgradeImages(manifest, cfg, targetVersion, changes)
}

// Recovery authenticates the saved images without depending on partially
// published live files. Admission separately checks current site references.
func (s *Service) verifyWAFVersionUpgradeImages(manifest softwareManifest, cfg core.WAFConfig, targetVersion string, changes []wafConfigChange) error {
	old, err := core.DecodeWAFConfig(manifest.Settings)
	sharedAdvance := wafSharedVersionAdvance(manifest.Version, targetVersion)
	if targetVersion != core.WAFVersion && !wafSharedRulesVersion(targetVersion) || err != nil || !wafLegacyVersion(manifest.Version) && !sharedAdvance || !wafHistoricalVersionValid(manifest.Version, old) || cfg.Policy.Revision != old.Policy.Revision+1 {
		return errors.New("WAF 历史迁移身份或修订号异常")
	}
	expected := old
	expected.Policy.Revision++
	want, _ := json.Marshal(expected)
	actual, _ := json.Marshal(cfg)
	if !bytes.Equal(want, actual) {
		return errors.New("WAF 版本迁移不能改变现有策略")
	}
	h, v := wafFiles(s)
	http, server := renderWAFPolicyVersion(old, manifest.Version)
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	files := map[string][]byte{h: []byte(http), v: []byte(server), s.softwareManifestPath("nginx-waf"): data}
	nextHTTP, nextServer := renderWAFPolicyVersion(cfg, targetVersion)
	nextManifest := manifest
	nextManifest.Version, nextManifest.Settings = targetVersion, core.WAFSettings(cfg)
	nextData, err := json.MarshalIndent(nextManifest, "", "  ")
	if err != nil {
		return err
	}
	nextData = append(nextData, '\n')
	nextFiles := map[string][]byte{h: []byte(nextHTTP), v: []byte(nextServer), s.softwareManifestPath("nginx-waf"): nextData}
	if len(changes) < 3 || sharedAdvance && len(changes) != 3 {
		return errors.New("WAF 版本迁移出现额外配置变化，未开始修改")
	}
	seen := map[string]bool{}
	for _, change := range changes {
		if change.OldExists && change.NextExists && (change.OldOwner == nil || change.NextOwner == nil || *change.OldOwner != *change.NextOwner) {
			return errors.New("WAF 版本迁移不能改变原文件 UID/GID")
		}
		want, ok := files[change.Path]
		if !ok && change.Path == s.wafCountryInstancePath() {
			if seen[change.Path] || validateWAFCountryGuardFile(manifest.Version, targetVersion, change) != nil {
				return errors.New("地域实例不属于原升级事务的唯一新成员")
			}
			seen[change.Path] = true
			continue
		}
		if ok && !bytes.Equal(change.NextData, nextFiles[change.Path]) {
			return errors.New("WAF 版本迁移包含策略或安装身份之外的变化")
		}
		if !ok && change.Path == s.systemPath(wafSharedBodyPath) && wafSharedRulesVersion(targetVersion) && activeNginxBodyScopes(cfg) > 0 {
			shared, err := wafSharedBodyPolicyFile(cfg.Body.EngineJobID)
			if err != nil || seen[change.Path] || change.OldExists || !change.NextExists || change.NextMode != 0640 || string(change.NextData) != shared {
				return errors.New("共享基础规则迁移存在未登记文件或生成偏差")
			}
			seen[change.Path] = true
			continue
		}
		if !ok && wafSharedRulesVersion(targetVersion) && old.Body != nil {
			if change.Path == s.systemPath(wafNativeMetadataPath) {
				before, e := wafNativeHTTPConfig(old, manifest.Version)
				after, f := wafNativeHTTPConfig(cfg, targetVersion)
				if e != nil || f != nil || string(change.NextData) != after {
					return errors.New("共享规则迁移加载配置与引擎不符")
				}
				want, ok = []byte(before), true
			}
			for _, site := range old.Body.Sites {
				policy, on := core.WAFEffectiveBodyPolicy(old, site.SiteID)
				if !on || change.Path != s.systemPath("/etc/panel/waf/body.d/"+site.SiteID+".conf") {
					continue
				}
				before, e := wafBodyPolicyFileVersion(policy, site.SiteID, old.Body.EngineJobID, manifest.Version)
				after, f := wafBodyPolicyFileVersion(policy, site.SiteID, cfg.Body.EngineJobID, targetVersion)
				if e != nil || f != nil || string(change.NextData) != after {
					return errors.New("共享规则迁移改变了站点请求体策略")
				}
				want, ok = []byte(before), true
			}
		}
		if !ok && wafCCObservationVersion(core.WAFVersion) && filepath.Dir(change.Path) == s.Config.ConfDir {
			if seen[change.Path] {
				return errors.New("WAF 历史迁移出现重复网站路径")
			}
			id := strings.TrimSuffix(filepath.Base(change.Path), ".conf")
			base := string(change.OldData)
			if !core.ValidID(id) || filepath.Base(change.Path) != id+".conf" || !strings.HasPrefix(base, "# managed by panel; site="+id) || strings.Contains(base, wafCCSiteBegin) || strings.Contains(base, wafCCSiteEnd) || !change.OldExists || !change.NextExists || change.OldMode != change.NextMode {
				return errors.New("WAF 历史迁移包含非受管或已修改的 CC 网站配置")
			}
			next, err := renderWAFCCSite(base, id, wafEffectiveMetadataMode(old, id), true)
			if err != nil || next == base || !bytes.Equal(change.NextData, []byte(next)) {
				return errors.New("WAF 历史迁移包含 CC 模式之外的网站变化")
			}
			seen[change.Path] = true
			continue
		}
		mode := os.FileMode(0640)
		if change.Path == s.softwareManifestPath("nginx-waf") {
			mode = 0600
		}
		if !ok || seen[change.Path] || !change.OldExists || !change.NextExists || change.OldMode != mode || change.NextMode != mode || !bytes.Equal(want, change.OldData) {
			return errors.New("WAF 历史规则、清单或权限在迁移前被修改，未开始写入")
		}
		seen[change.Path] = true
	}
	for _, path := range []string{h, v, s.softwareManifestPath("nginx-waf")} {
		if !seen[path] {
			return errors.New("WAF 版本迁移遗漏共享规则或清单")
		}
	}
	if core.WAFCountryVersion(targetVersion) && !sharedAdvance && !seen[s.wafCountryInstancePath()] {
		return errors.New("WAF 版本迁移遗漏地域实例身份")
	}
	if wafSharedRulesVersion(targetVersion) && !sharedAdvance && activeNginxBodyScopes(cfg) > 0 {
		if !seen[s.systemPath(wafSharedBodyPath)] || !seen[s.systemPath(wafNativeMetadataPath)] {
			return errors.New("WAF 版本迁移遗漏共享请求体文件或加载器")
		}
		for _, site := range cfg.Body.Sites {
			if _, on := core.WAFEffectiveBodyPolicy(cfg, site.SiteID); on && !seen[s.systemPath("/etc/panel/waf/body.d/"+site.SiteID+".conf")] {
				return errors.New("WAF 版本迁移遗漏原有站点请求体规则")
			}
		}
	}
	return nil
}
