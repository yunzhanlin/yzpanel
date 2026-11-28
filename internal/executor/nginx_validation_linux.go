//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/nginxcontrol"
	"net/http"
	"os"
	"time"
)

// Filesystem sandboxes have private configuration and injected command runners;
// this check protects the actual managed host. No request supplies meminfo or
// a memory allowance. A proposed format and scope count come only from a
// normalized WAF manifest/plan inside Root, before publication.
func (s *Service) admitNginxValidation(ctx context.Context, proposed ...nginxValidationPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(proposed) > 1 {
		return errors.New("Nginx 内存核验范围无效")
	}
	policy := nginxValidationPolicy{}
	if len(proposed) == 1 {
		policy = proposed[0]
		if _, err := nginxValidationMemoryForPolicy(policy); err != nil {
			return err
		}
	}
	if s.Config.SystemRoot != "/" || s.Config.SitesDir != "/srv/panel/sites" {
		return nil
	}
	if len(proposed) == 0 {
		manifest, err := s.readSoftwareManifest("nginx-waf")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			cfg, err := core.DecodeWAFConfig(manifest.Settings)
			if err != nil {
				return err
			}
			policy = nginxValidationPolicy{Scopes: activeNginxBodyScopes(cfg), Version: manifest.Version}
		}
	}
	info, err := readModuleProcFile("/proc/meminfo", 65536)
	if err != nil {
		return fmt.Errorf("无法核对可用内存，未启动 Nginx 配置校验: %w", err)
	}
	return checkNginxPolicyMemory(info, policy)
}

// Publication withholds the installed manifest until runtime checks pass.
// Charge the exact saved target image, never that still-old live manifest.
func (s *Service) nginxWAFGuardValidationPolicy(g nginxGuard) (nginxValidationPolicy, error) {
	var policy nginxValidationPolicy
	if g.WAF == nil {
		return policy, errors.New("联合校验缺少 WAF 恢复图像")
	}
	seen := false
	for _, c := range g.WAF.Files.Changes {
		if c.Path != s.softwareManifestPath("nginx-waf") {
			continue
		}
		var manifest softwareManifest
		if seen || !c.NextExists || c.NextMode != 0600 || decodeNginxGuardObject(c.NextData, &manifest) != nil || manifest.ID != "nginx-waf" {
			return policy, errors.New("联合校验目标清单无效或重复")
		}
		cfg, err := core.DecodeWAFConfig(manifest.Settings)
		if err != nil {
			return policy, err
		}
		policy = nginxValidationPolicy{Scopes: activeNginxBodyScopes(cfg), Version: manifest.Version}
		seen = true
	}
	if !seen {
		return policy, errors.New("联合校验缺少目标清单")
	}
	_, err := nginxValidationMemoryForPolicy(policy)
	return policy, err
}

func nginxSwitchRequestContext(w http.ResponseWriter, r *http.Request) (context.Context, context.CancelFunc, error) {
	if err := r.Context().Err(); err != nil {
		return nil, nil, err
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(nginxcontrol.Response)); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), nginxcontrol.Operation)
	return ctx, cancel, nil
}

// Full validation parses every site's native WAF. Use the existing explicit
// timed runner, not Run's ordinary 20s command window. No budget comes from a
// request; a shorter caller deadline always wins.
func (s *Service) validateNginxFile(ctx context.Context, binary, config string, proposed ...nginxValidationPolicy) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, nginxcontrol.Validation)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := s.admitNginxValidation(ctx, proposed...); err != nil {
		return "", err
	}
	if s.Config.RunWait == nil {
		return "", errors.New("Nginx 有界核验执行器缺失")
	}
	out, err := s.Config.RunWait(ctx, nginxcontrol.Validation, binary, "-t", "-c", config)
	if ctx.Err() != nil {
		return out, fmt.Errorf("Nginx 配置核验未在调用期限内完成: %w", errors.Join(ctx.Err(), err))
	}
	return out, err
}
