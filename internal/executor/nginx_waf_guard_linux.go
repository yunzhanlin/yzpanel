//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"sort"
)

// One immutable recovery set is embedded in the existing Nginx guard; there is
// no second pending journal whose commit could disagree with the selection.
type nginxWAFGuard struct {
	Format        int                  `json:"format"`
	SoftwareJobID string               `json:"software_job_id,omitempty"`
	SoftwareMode  string               `json:"software_mode,omitempty"`
	OldEngine     wafEngineBuildRecord `json:"old_engine"`
	NewEngine     wafEngineBuildRecord `json:"new_engine"`
	Files         wafTransaction       `json:"files"`
}

func sameNginxWAFEngine(a, b wafEngineBuildRecord) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

func nginxGuardReleaseBinary(id string) string {
	if id == "nginx-system" {
		return "/usr/sbin/nginx"
	}
	r, ok := runtimecatalog.Find(id)
	if !ok || r.Family != "nginx" {
		return ""
	}
	return r.CLI()
}

func (s *Service) nginxWAFTransactionService() *Service {
	return &Service{Config: s.Config, fileTransactionApplication: "nginx-switch"}
}

func decodeNginxGuardObject(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if e := d.Decode(value); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("联合恢复记录包含额外数据")
	}
	return nil
}

func (s *Service) validateNginxWAFGuard(g nginxGuard) error {
	w := g.WAF
	if w != nil && w.Format == 2 {
		return s.validateWAFColdGuard(g)
	}
	if w != nil && w.Format == 3 {
		return s.validateWAFPassiveGuard(g)
	}
	if w == nil || w.Format != 1 || w.SoftwareJobID != "" || w.SoftwareMode != "" || g.OldID == g.NewID || w.Files.Format != 2 || w.Files.ID != g.JobID || w.Files.State != "applying" {
		return errors.New("Nginx/WAF 联合恢复身份或格式异常")
	}
	for i, engine := range []wafEngineBuildRecord{w.OldEngine, w.NewEngine} {
		id := g.OldID
		if i == 1 {
			id = g.NewID
		}
		if err := wafGuardBuildRecordContract(g.State, engine); err != nil {
			return err
		}
		if engine.NginxBinary != nginxGuardReleaseBinary(id) || engine.NginxReleaseID != "" && engine.NginxReleaseID != id {
			return errors.New("Nginx/WAF 联合恢复的程序与版本绑定不符")
		}
	}
	if w.OldEngine.JobID == w.NewEngine.JobID {
		return errors.New("不同 Nginx 程序不可绑定同一原生模块")
	}
	if err := s.nginxWAFTransactionService().wafTransactionContract(w.Files); err != nil {
		return err
	}
	changes := map[string]wafConfigChange{}
	for _, c := range w.Files.Changes {
		changes[c.Path] = c
	}
	selector, ok := changes[s.systemPath(nginxActiveFile)]
	if !ok || w.Files.Changes[0].Path != selector.Path || !selector.NextExists || selector.NextMode != 0600 || selector.OldExists && selector.OldMode != 0600 {
		return errors.New("联合恢复缺少完整 Nginx 选择器")
	}
	var oldID, newID nginxSelection
	if selector.OldExists {
		if decodeNginxGuardObject(selector.OldData, &oldID) != nil || oldID.ID != g.OldID {
			return errors.New("原 Nginx 选择器与恢复入口不符")
		}
	} else if g.OldID != "nginx-system" {
		return errors.New("非系统入口缺失原选择器")
	}
	if decodeNginxGuardObject(selector.NextData, &newID) != nil || newID.ID != g.NewID {
		return errors.New("目标 Nginx 选择器与恢复入口不符")
	}
	manifest, ok := changes[s.softwareManifestPath("nginx-waf")]
	if !ok || !manifest.OldExists || !manifest.NextExists || manifest.OldMode != 0600 || manifest.NextMode != 0600 {
		return errors.New("联合恢复缺少原生 WAF 完整清单")
	}
	var before, after softwareManifest
	if decodeNginxGuardObject(manifest.OldData, &before) != nil || decodeNginxGuardObject(manifest.NextData, &after) != nil || before.ID != "nginx-waf" || after.ID != before.ID || before.Version != after.Version || before.InstalledAt != after.InstalledAt {
		return errors.New("联合切换不得改变 WAF 安装身份或版本")
	}
	if len(before.Previous) != len(after.Previous) {
		return errors.New("联合切换不得改变已有恢复元数据")
	}
	for k, v := range before.Previous {
		if after.Previous[k] != v {
			return errors.New("联合切换不得改变已有恢复元数据")
		}
	}
	oldCfg, err := core.DecodeWAFConfig(before.Settings)
	if err != nil {
		return err
	}
	newCfg, err := core.DecodeWAFConfig(after.Settings)
	if err != nil {
		return err
	}
	if oldCfg.Body == nil || newCfg.Body == nil || oldCfg.Body.EngineJobID != w.OldEngine.JobID || newCfg.Body.EngineJobID != w.NewEngine.JobID {
		return errors.New("WAF 清单未绑定联合恢复的原生引擎")
	}
	newCfg.Body.EngineJobID = oldCfg.Body.EngineJobID
	a, _ := json.Marshal(core.WAFSettings(oldCfg))
	b, _ := json.Marshal(core.WAFSettings(newCfg))
	if !bytes.Equal(a, b) {
		return errors.New("Nginx 联合切换不得更改原有防护策略、名单或日志设置")
	}
	newCfg.Body.EngineJobID = w.NewEngine.JobID
	main, ok := changes[s.Config.NginxConf]
	if !ok || !main.OldExists || !main.NextExists || main.OldMode != main.NextMode {
		return errors.New("联合恢复缺少完整 Nginx 主配置")
	}
	instance, exists := changes[s.wafCountryInstancePath()]
	if after.Version != core.WAFCountryDataVersion && exists {
		return errors.New("旧版联合切换不能携带地域实例写入")
	}
	missingHistoricalInstance := !exists && wafGuardPreCountryInstance(g, before.Version, after.Version)
	if after.Version == core.WAFCountryDataVersion && !missingHistoricalInstance && (!exists || validateWAFCountryGuardFile(before.Version, after.Version, instance) != nil) {
		return errors.New("联合切换遗漏或改变地域安装实例")
	}
	active := 0
	allowedChanges := map[string]bool{s.systemPath(nginxActiveFile): true, s.Config.NginxConf: true, s.softwareManifestPath("nginx-waf"): true, s.wafCountryInstancePath(): true}
	for _, site := range oldCfg.Body.Sites {
		policy, on := core.WAFEffectiveBodyPolicy(oldCfg, site.SiteID)
		if !on {
			continue
		}
		active++
		path := s.systemPath("/etc/panel/waf/body.d/" + site.SiteID + ".conf")
		c, exists := changes[path]
		oldRules, e := wafBodyPolicyFileVersion(policy, site.SiteID, w.OldEngine.JobID, before.Version)
		newRules, f := wafBodyPolicyFileVersion(policy, site.SiteID, w.NewEngine.JobID, after.Version)
		if !exists || e != nil || f != nil || !c.OldExists || !c.NextExists || c.OldMode != 0640 || c.NextMode != 0640 || string(c.OldData) != wafClosedHistoryBodyText(g.State, w.OldEngine, oldRules) || string(c.NextData) != wafClosedHistoryBodyText(g.State, w.NewEngine, newRules) {
			return errors.New("联合恢复遗漏或改变网站原有请求体策略")
		}
		if siteConfig, exists := changes[filepath.Join(s.Config.ConfDir, site.SiteID+".conf")]; !exists || !siteConfig.OldExists || !siteConfig.NextExists {
			return errors.New("联合恢复遗漏受保护网站配置")
		}
		allowedChanges[path] = true
	}
	if wafSharedRulesVersion(before.Version) && active > 0 {
		path := s.systemPath(wafSharedBodyPath)
		c, exists := changes[path]
		a, e := wafSharedBodyPolicyFile(w.OldEngine.JobID)
		b, f := wafSharedBodyPolicyFile(w.NewEngine.JobID)
		if !exists || e != nil || f != nil || !c.OldExists || !c.NextExists || c.OldMode != 0640 || c.NextMode != 0640 || string(c.OldData) != wafClosedHistoryBodyText(g.State, w.OldEngine, a) || string(c.NextData) != wafClosedHistoryBodyText(g.State, w.NewEngine, b) {
			return errors.New("联合恢复遗漏或改变共享请求体基础规则")
		}
		allowedChanges[path] = true
		path = s.systemPath(wafNativeMetadataPath)
		c, exists = changes[path]
		a, e = wafNativeHTTPConfig(oldCfg, before.Version)
		b, f = wafNativeHTTPConfig(newCfg, after.Version)
		if !exists || e != nil || f != nil || !c.OldExists || !c.NextExists || c.OldMode != 0640 || c.NextMode != 0640 || string(c.OldData) != a || string(c.NextData) != b {
			return errors.New("联合恢复共享请求体加载与原生引擎不符")
		}
		allowedChanges[path] = true
	}
	oldMain, err := renderWAFBodyLoader(string(main.OldData), w.OldEngine.JobID, active > 0)
	if err != nil || oldMain != string(main.OldData) {
		return errors.New("原模块加载与已保存引擎不符")
	}
	nextMain, err := renderWAFBodyLoader(string(main.OldData), w.NewEngine.JobID, active > 0)
	if err != nil || nextMain != string(main.NextData) {
		return errors.New("联合切换改变了模块加载之外的主配置")
	}
	h, v := wafFiles(s)
	oldHTTP, oldServer := renderWAFPolicyVersion(oldCfg, before.Version)
	newHTTP, newServer := renderWAFPolicyVersion(newCfg, after.Version)
	for _, item := range []struct{ path, before, after string }{{h, oldHTTP, newHTTP}, {v, oldServer, newServer}} {
		c, exists := changes[item.path]
		if !exists || !c.OldExists || !c.NextExists || string(c.OldData) != item.before || string(c.NextData) != item.after {
			return errors.New("联合恢复的共享规则或引擎指纹与完整策略不符")
		}
		allowedChanges[item.path] = true
	}
	for _, path := range []string{h, v, s.systemPath("/etc/panel/waf/http.d/20-panel-native-waf.conf")} {
		if _, exists := changes[path]; !exists {
			return errors.New("联合恢复缺少共享防护配置")
		}
	}
	for _, c := range w.Files.Changes {
		if c.OldExists && c.NextExists && (c.OldMode != c.NextMode || c.OldOwner == nil || c.NextOwner == nil || *c.OldOwner != *c.NextOwner) {
			return errors.New("联合切换不得改变配置文件权限或归属")
		}
		if !allowedChanges[c.Path] && (c.OldExists != c.NextExists || !bytes.Equal(c.OldData, c.NextData)) {
			return errors.New("联合切换试图改变其他网站或共享策略")
		}
	}
	return nil
}

// Capture unchanged shared/site policy too: a partial selector/module rollback
// must not overwrite an operator's independent edit to the original protection.
// Only a missing managed selector directory is created here; active files are
// untouched. Native program/ABI verification belongs to admission.
func (s *Service) prepareNginxWAFGuard(g nginxGuard, oldEngine, nextEngine wafEngineBuildRecord, planned []wafConfigChange) (nginxGuard, error) {
	return s.prepareNginxWAFGuardFormat(g, oldEngine, nextEngine, planned, 1)
}

func (s *Service) prepareNginxWAFGuardFormat(g nginxGuard, oldEngine, nextEngine wafEngineBuildRecord, planned []wafConfigChange, format int) (nginxGuard, error) {
	return s.prepareNginxWAFGuardDetails(g, oldEngine, nextEngine, planned, format, "", "")
}

func (s *Service) prepareNginxWAFGuardDetails(g nginxGuard, oldEngine, nextEngine wafEngineBuildRecord, planned []wafConfigChange, format int, job, mode string) (nginxGuard, error) {
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		return g, err
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil || cfg.Body == nil && format != 3 {
		return g, errors.New("原生 WAF 完整配置不可读取")
	}
	byPath := map[string]wafConfigChange{}
	for _, c := range planned {
		if _, exists := byPath[c.Path]; exists {
			return g, errors.New("联合切换包含重复配置")
		}
		if c.Path == s.softwareManifestPath("nginx-waf") {
			var next softwareManifest
			if err := decodeNginxGuardObject(c.NextData, &next); err != nil {
				return g, err
			}
			next.Previous = manifest.Previous
			c.NextData, err = json.MarshalIndent(next, "", "  ")
			if err != nil {
				return g, err
			}
			c.NextData = append(c.NextData, '\n')
		}
		byPath[c.Path] = c
	}
	h, v := wafFiles(s)
	paths := []string{s.Config.NginxConf, s.softwareManifestPath("nginx-waf"), h, v, s.systemPath("/etc/panel/waf/http.d/20-panel-native-waf.conf")}
	if manifest.Version == core.WAFCountryDataVersion {
		paths = append(paths, s.wafCountryInstancePath())
	}

	if wafSharedRulesVersion(manifest.Version) || format == 3 {
		paths = append(paths, s.systemPath(wafSharedBodyPath))
	}
	if cfg.Body != nil {
		for _, site := range cfg.Body.Sites {
			if _, on := core.WAFEffectiveBodyPolicy(cfg, site.SiteID); on {
				paths = append(paths, s.systemPath("/etc/panel/waf/body.d/"+site.SiteID+".conf"), filepath.Join(s.Config.ConfDir, site.SiteID+".conf"))
			}
		}
	}
	for _, path := range paths {
		if _, exists := byPath[path]; exists {
			continue
		}
		b, err := s.nginxWAFStableBackup(path)
		if err != nil {
			return g, err
		}
		byPath[path] = wafConfigChange{Path: path, OldData: b.data, NextData: b.data, OldExists: b.existed, NextExists: b.existed, OldMode: b.mode, NextMode: b.mode, OldOwner: b.owner, NextOwner: b.owner}
	}
	path := s.systemPath(nginxActiveFile)
	if _, exists := byPath[path]; exists {
		return g, errors.New("WAF 计划不允许提供 Nginx 选择器")
	}
	// A fresh installation implicitly selects system Nginx and need not have
	// either the selector or its parent yet. Use the same ancestor ownership
	// checks as file publication; never follow or repair an unsafe directory.
	if err := s.wafOwnedDirectory(filepath.Dir(path), true); err != nil {
		return g, err
	}
	b, err := s.nginxWAFStableBackup(path)
	if err != nil {
		return g, err
	}
	next, _ := json.Marshal(nginxSelection{ID: g.NewID})
	owner := b.owner
	if owner == nil {
		owner = &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	}
	byPath[path] = wafConfigChange{Path: path, OldData: b.data, OldExists: b.existed, OldMode: b.mode, OldOwner: b.owner, NextData: next, NextExists: true, NextMode: 0600, NextOwner: owner}
	if format == 2 || format == 3 {
		mode := b.mode
		if !b.existed {
			mode = 0
		}
		byPath[path] = wafConfigChange{Path: path, OldData: b.data, NextData: b.data, OldExists: b.existed, NextExists: b.existed, OldMode: mode, NextMode: mode, OldOwner: b.owner, NextOwner: b.owner}
	}
	tx := wafTransaction{Format: 2, ID: g.JobID, State: "applying", CreatedAt: core.Now(), Digests: map[string]string{}}
	// Restore in reverse: the original selector is the final replacement.
	tx.Changes = append(tx.Changes, byPath[path])
	delete(byPath, path)
	names := make([]string, 0, len(byPath))
	for name := range byPath {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		tx.Changes = append(tx.Changes, byPath[name])
	}
	for _, c := range tx.Changes {
		tx.Digests[c.Path+":old"] = core.Hash(string(c.OldData))
		tx.Digests[c.Path+":next"] = core.Hash(string(c.NextData))
	}
	g.WAF = &nginxWAFGuard{Format: format, SoftwareJobID: job, SoftwareMode: mode, OldEngine: oldEngine, NewEngine: nextEngine, Files: tx}
	return g, validateNginxGuard(s, g)
}

func (s *Service) nginxWAFStableBackup(path string) (fileBackup, error) {
	b := fileBackup{path: path, mode: 0644}
	if !s.nginxWAFTransactionService().wafChangePathAllowed(path) {
		return b, errors.New("联合恢复配置路径不在固定受管目录中")
	}
	if err := s.wafOwnedDirectory(filepath.Dir(path), false); err != nil {
		return b, err
	}
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if err = ownedRuntimePath(path, false); err != nil {
		return b, err
	}
	owner, err := fileOwnerForInfo(before)
	if err != nil {
		return b, err
	}
	data, err := apacheWAFReadStableFile(path, wafTransactionBytes)
	if err != nil {
		return b, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return b, err
	}
	afterOwner, err := fileOwnerForInfo(after)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || *owner != *afterOwner || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return b, errors.New("联合恢复配置在备份期间被外部修改")
	}
	b.data, b.existed, b.mode, b.owner = data, true, before.Mode().Perm(), owner
	return b, nil
}

// The caller holds the shared web lock and the WAF configuration lock. Check
// the complete set before the first replacement; retries accept only exact old
// or exact new bytes, modes and owners, never a third party's edit.
func (s *Service) restoreNginxWAFGuardFiles(g nginxGuard) error {
	if err := validateNginxGuard(s, g); err != nil {
		return err
	}
	checker := s.nginxWAFTransactionService()
	for _, c := range g.WAF.Files.Changes {
		old, err := checker.wafCurrentMatches(c, false)
		if err != nil {
			return err
		}
		next, err := checker.wafCurrentMatches(c, true)
		if err != nil {
			return err
		}
		if !old && !next {
			return errors.New("联合恢复配置已被外部修改，保留记录且不覆盖")
		}
	}
	for i := len(g.WAF.Files.Changes) - 1; i >= 0; i-- {
		c := g.WAF.Files.Changes[i]
		// Preserve unchanged files' identity as well as their bytes.
		if old, err := checker.wafCurrentMatches(c, false); err != nil {
			return err
		} else if old {
			continue
		}
		if err := wafApplyChange(c, false); err != nil {
			return err
		}
	}
	for _, c := range g.WAF.Files.Changes {
		if ok, err := checker.wafCurrentMatches(c, false); err != nil || !ok {
			return errors.New("联合恢复后的完整原配置未通过核对")
		}
	}
	return nil
}
