//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// A ready marker is only an inventory candidate; admission below verifies the
// actual fixed Nginx, module, library and complete engine tree again.
func matchingNginxWAFRecords(records []wafEngineBuildRecord, release string) ([]wafEngineBuildRecord, error) {
	binary := nginxGuardReleaseBinary(release)
	if binary == "" {
		return nil, errors.New("Nginx 目标不在固定目录")
	}
	out := []wafEngineBuildRecord{}
	for _, r := range records {
		if r.State != "ready" || r.NginxBinary != binary {
			continue
		}
		if err := wafBuildRecordContract(r); err != nil {
			return nil, err
		}
		if r.NginxReleaseID != "" && r.NginxReleaseID != release {
			return nil, errors.New("WAF 目标记录绑定不符")
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := time.Parse(time.RFC3339, out[i].FinishedAt)
		b, _ := time.Parse(time.RFC3339, out[j].FinishedAt)
		if a.Equal(b) {
			return out[i].JobID < out[j].JobID
		}
		return a.After(b)
	})
	return out, nil
}

func (s *Service) matchingNginxWAFEngine(ctx context.Context, release string) (wafEngineBuildRecord, error) {
	var empty wafEngineBuildRecord
	if err := s.wafOwnedDirectory(wafEngineJobs, false); err != nil {
		return empty, err
	}
	entries, err := os.ReadDir(wafEngineJobs)
	if err != nil || len(entries) > 64 {
		return empty, errors.New("原生引擎记录不可读取或超过64份")
	}
	records := make([]wafEngineBuildRecord, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if entry.IsDir() || entry.Name() != id+".json" || !core.ValidID(id) {
			return empty, errors.New("原生引擎目录包含未知条目，未选择不完整清单")
		}
		r, err := readWAFBuildRecord(id)
		if err != nil {
			return empty, err
		}
		records = append(records, r)
	}
	candidates, err := matchingNginxWAFRecords(records, release)
	if err != nil {
		return empty, err
	}
	if len(candidates) == 0 {
		return empty, errors.New("请先为目标 Nginx 构建匹配的原生 WAF 引擎；原防护保持启用")
	}
	// Do not silently select an older engine when the preferred complete record
	// is damaged: retain the evidence and ask the operator to inspect it.
	chosen := candidates[0]
	if err := verifyWAFEngineProgramContext(ctx, chosen.JobID); err != nil {
		return empty, err
	}
	actual, err := readWAFBuildRecord(chosen.JobID)
	if err != nil || !sameNginxWAFEngine(chosen, actual) {
		return empty, errors.New("匹配 WAF 记录在准入期间变化")
	}
	return chosen, nil
}

func (s *Service) planNginxWAFSwitch(ctx context.Context, g nginxGuard) (nginxGuard, error) {
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if errors.Is(err, os.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return g, err
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return g, err
	}
	if cfg.Body == nil || g.OldID == g.NewID {
		return g, nil
	}
	if s.Config.SystemRoot != "/" || s.Config.SitesDir != "/srv/panel/sites" {
		return g, errors.New("原生联合切换仅在真实受管入口执行")
	}
	if err := verifyWAFEngineBuildContext(ctx, cfg.Body.EngineJobID); err != nil {
		return g, err
	}
	oldBinary := nginxGuardReleaseBinary(g.OldID)
	if err := s.nginxRunningBinary(ctx, oldBinary); err != nil {
		return g, err
	}
	if err := s.verifyWAFReloadVersion(ctx, cfg, oldBinary, manifest.Version); err != nil {
		return g, err
	}
	old, err := readWAFBuildRecord(cfg.Body.EngineJobID)
	if err != nil {
		return g, err
	}
	next, err := s.matchingNginxWAFEngine(ctx, g.NewID)
	if err != nil {
		return g, err
	}
	cfg.Body.EngineJobID = next.JobID
	changes, err := s.planWAFConfigurationVersion(cfg, false, manifest.Version)
	if err != nil {
		return g, err
	}
	return s.prepareNginxWAFGuard(g, old, next, changes)
}

// Test the new module with the current includes before any active file is
// replaced. Keep the preview beside the real main file so relative includes
// retain their original meaning. The suffix is not a .conf include candidate.
func (s *Service) preflightNginxWAFSwitch(ctx context.Context, g nginxGuard) (ret error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNginxGuard(s, g); err != nil {
		return err
	}
	var content []byte
	for _, c := range g.WAF.Files.Changes {
		if c.Path == s.Config.NginxConf {
			content = c.NextData
		}
	}
	dir := filepath.Dir(s.Config.NginxConf)
	if err := s.wafOwnedDirectory(dir, false); err != nil {
		return err
	}
	path := filepath.Join(dir, ".panel-nginx-switch-"+g.JobID+".preview")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if errors.Is(err, os.ErrExist) {
		// A killed preflight may leave its own exact private preview. Never
		// truncate an unexpected file or remove another operation's evidence.
		if err = ownedRuntimePath(path, false); err != nil {
			return err
		}
		data, e := apacheWAFReadStableFile(path, wafTransactionBytes)
		st, se := os.Lstat(path)
		if e != nil || se != nil || !nginxPrivatePreviewIdentity(st) || !bytes.Equal(data, content) {
			return errors.New("目标预检文件已存在且身份或内容不符")
		}
	} else if err != nil {
		return err
	} else {
		_, writeErr := f.Write(content)
		syncErr := f.Sync()
		closeErr := f.Close()
		if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
			return err
		}
	}
	identity, err := os.Lstat(path)
	if err != nil || !nginxPrivatePreviewIdentity(identity) {
		return errors.Join(err, errors.New("目标预检文件归属或链接数异常"))
	}
	defer func() {
		current, e := os.Lstat(path)
		data, readErr := apacheWAFReadStableFile(path, wafTransactionBytes)
		if e != nil || readErr != nil || !os.SameFile(identity, current) || !nginxPrivatePreviewIdentity(current) || current.Sys().(*syscall.Stat_t).Gid != identity.Sys().(*syscall.Stat_t).Gid || !bytes.Equal(data, content) {
			ret = errors.Join(ret, errors.New("目标预检文件被修改，保留现场"))
			return
		}
		ret = errors.Join(ret, os.Remove(path))
	}()
	_, err = s.validateNginxFile(ctx, g.WAF.NewEngine.NginxBinary, path)
	return err
}

func nginxPrivatePreviewIdentity(st os.FileInfo) bool {
	if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return false
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	return ok && v.Uid == uint32(os.Geteuid()) && v.Nlink == 1
}

func (s *Service) nginxWAFFilesMatch(g nginxGuard, next bool) error {
	checker := s.nginxWAFTransactionService()
	for _, c := range g.WAF.Files.Changes {
		ok, err := checker.wafCurrentMatches(c, next)
		if err != nil || !ok {
			return fmt.Errorf("联合切换文件与已记录状态不符: %s", filepath.Base(c.Path))
		}
	}
	return nil
}

// The guard and independent timer must already be durable. The manifest is
// withheld until actual runtime, sites and the new policy probe all pass.
func (s *Service) publishNginxWAFFiles(ctx context.Context, g nginxGuard) error {
	if g.State != "pending" {
		return errors.New("只允许发布尚未提交的联合切换任务")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateNginxGuard(s, g); err != nil {
		return err
	}
	if err := s.nginxWAFFilesMatch(g, false); err != nil {
		return err
	}
	policy, err := s.nginxWAFGuardValidationPolicy(g)
	if err != nil {
		return err
	}
	if err := s.admitNginxValidation(ctx, policy); err != nil {
		return err
	}
	manifest := s.softwareManifestPath("nginx-waf")
	selector := s.systemPath(nginxActiveFile)
	checker := s.nginxWAFTransactionService()
	apply := func(c wafConfigChange) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, err := checker.wafCurrentMatches(c, false)
		if err != nil || !ok {
			return errors.New("联合切换发布期间配置被修改")
		}
		if ok, err = checker.wafCurrentMatches(c, true); err != nil {
			return err
		} else if ok {
			return nil
		}
		return wafApplyChange(c, true)
	}
	for _, c := range g.WAF.Files.Changes {
		if c.Path != manifest && c.Path != selector {
			if err := apply(c); err != nil {
				return err
			}
		}
	}
	if _, err := s.validateNginxFile(ctx, nginxGuardReleaseBinary(g.NewID), s.Config.NginxConf, policy); err != nil {
		return err
	}
	for _, c := range g.WAF.Files.Changes {
		if c.Path == selector {
			return apply(c)
		}
	}
	return errors.New("联合发布缺少 Nginx 选择器")
}

func (s *Service) confirmNginxWAFSwitch(ctx context.Context, g nginxGuard) error {
	if g.State != "pending" {
		return errors.New("联合切换任务已离开待提交状态")
	}
	if wafGuardHasEngine(g) {
		if err := verifyWAFEngineBuildContext(ctx, g.WAF.NewEngine.JobID); err != nil {
			return err
		}
		actual, err := readWAFBuildRecord(g.WAF.NewEngine.JobID)
		if err != nil || !sameNginxWAFEngine(actual, g.WAF.NewEngine) {
			return errors.New("切换后的原生引擎身份发生变化")
		}
	}
	var change wafConfigChange
	for _, c := range g.WAF.Files.Changes {
		if c.Path == s.softwareManifestPath("nginx-waf") {
			change = c
		}
	}
	var manifest softwareManifest
	if err := decodeNginxGuardObject(change.NextData, &manifest); err != nil {
		return err
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil {
		return err
	}
	if err = s.verifyWAFReloadVersion(ctx, cfg, nginxGuardReleaseBinary(g.NewID), manifest.Version); err != nil {
		return err
	}
	checker := s.nginxWAFTransactionService()
	if ok, err := checker.wafCurrentMatches(change, false); err != nil || !ok {
		return errors.New("提交前 WAF 清单被外部修改")
	}
	if err := wafApplyChange(change, true); err != nil {
		return err
	}
	return s.nginxWAFFilesMatch(g, true)
}

// Reconcile a lost reply from an already committed operation. Observe current
// policy instead of replaying old saved settings over later operator changes.
func (s *Service) observeNginxSwitch(ctx context.Context, g nginxGuard, sites []core.Site) (*core.NginxSwitchReceipt, error) {
	selected, err := activeNginx()
	if err != nil || selected != g.NewID {
		return nil, errors.New("已提交任务与当前 Nginx 入口不一致，请刷新核对")
	}
	binary, err := nginxReleaseBinary(selected)
	if err != nil {
		return nil, err
	}
	if err := s.nginxRunningBinary(ctx, binary); err != nil {
		return nil, err
	}
	if _, err := s.validateNginxFile(ctx, binary, s.Config.NginxConf); err != nil {
		return nil, err
	}
	if err := s.checkSites(ctx, sites); err != nil {
		return nil, err
	}
	r := &core.NginxSwitchReceipt{JobID: g.JobID, ReleaseID: g.NewID, State: "committed"}
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if err == nil {
		cfg, err := core.DecodeWAFConfig(manifest.Settings)
		if err != nil {
			return nil, err
		}
		if cfg.Body != nil {
			if err := verifyWAFEngineBuildContext(ctx, cfg.Body.EngineJobID); err != nil {
				return nil, err
			}
			r.WAFEngineJobID = cfg.Body.EngineJobID
		}
		if err := s.verifyWAFReloadVersion(ctx, cfg, binary, manifest.Version); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return r, nil
}

// Parsing helper shared with tests: no account, token, path or saved rule
// material is returned in a public completion receipt.
func nginxSwitchReceipt(g nginxGuard) *core.NginxSwitchReceipt {
	if g.State != "committed" || wafSoftwareGuard(g) {
		return nil
	}
	r := &core.NginxSwitchReceipt{JobID: g.JobID, ReleaseID: g.NewID, State: "committed"}
	if g.WAF != nil {
		r.WAFEngineJobID = g.WAF.NewEngine.JobID
	}
	return r
}
