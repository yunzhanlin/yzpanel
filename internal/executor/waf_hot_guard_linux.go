//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"os"
)

// Ordinary Web writers must not reload full historical CRS while the panel
// already understands the controlled shared update. Read-only health and
// independent recovery do not pass through this admission check.
func (s *Service) requireSharedWAFForHotMutation() error {
	if !wafSharedRulesVersion(core.WAFVersion) {
		return nil
	}
	m, err := s.readSoftwareManifest("nginx-waf")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg, err := core.DecodeWAFConfig(m.Settings)
	if err != nil || !wafHistoricalVersionValid(m.Version, cfg) {
		return errors.New("防火墙原规则格式不可核实，未修改网站配置")
	}
	if !wafSharedRulesVersion(m.Version) && activeNginxBodyScopes(cfg) > 0 {
		return errors.New("请先在 Nginx 防火墙管理页更新防火墙并保留原配置，再修改、停用或卸载防护及相关网站配置")
	}
	return nil
}
