package executor

import (
	"errors"
	"fmt"
	"local/panel/internal/core"
)

const nginxMemoryMiB uint64 = 1 << 20

// A policy is made from a verified manifest/plan inside Root. Neither format
// nor allowance is accepted from a Web request.
type nginxValidationPolicy struct {
	Scopes  int
	Version string
}

func nginxValidationMemoryForPolicy(policy nginxValidationPolicy) (uint64, error) {
	if policy.Scopes < 0 || policy.Scopes > 1024 {
		return 0, errors.New("Nginx 原生防护内存范围无效")
	}
	if wafSharedRulesVersion(policy.Version) {
		// M377–M382 measured shared rules below 196 MiB for eight scopes,
		// including real worker handoffs. Reserve a 192 MiB base, 4 MiB per
		// scope and another 128 MiB for the host. This admission estimate is
		// not a native hard cap or a claim of unbounded-duration stability.
		return (192 + uint64(policy.Scopes)*4 + 128) * nginxMemoryMiB, nil
	}
	switch policy.Version {
	case "":
		if policy.Scopes != 0 {
			return 0, errors.New("缺少 Nginx 原生防护规则格式，未启动配置校验")
		}
	case "2.0.1":
		if policy.Scopes != 0 {
			return 0, errors.New("原规则版本不支持请求体范围，未启动配置校验")
		}
	case "2.1.0", "2.1.1", "2.2.0", "2.3.0", "2.4.0", "2.5.0", "2.5.1", "2.5.2":

	default:
		return 0, errors.New("未知 Nginx 原生防护规则格式，未启动配置校验")
	}
	// M374's eight full-CRS scopes reached about 545 MiB before global OOM.
	// Historical renders keep their conservative reservation, even after
	// the catalog activates a shared-rules implementation.
	return (64 + uint64(policy.Scopes)*72 + 128) * nginxMemoryMiB, nil
}

func nginxValidationMemoryRequired(sites int) (uint64, error) {
	return nginxValidationMemoryForPolicy(nginxValidationPolicy{Scopes: sites, Version: "2.5.2"})
}

func checkNginxPolicyMemory(info []byte, policy nginxValidationPolicy) error {
	required, err := nginxValidationMemoryForPolicy(policy)
	if err != nil {
		return err
	}
	available := memoryAvailable(info)
	if available == 0 {
		return errors.New("无法核对可用内存，未启动 Nginx 配置校验")
	}
	if available < required {
		return fmt.Errorf("可用内存不足，未启动 Nginx 配置校验：需要至少 %d MiB，当前 %d MiB；请先释放内存后重试", required/nginxMemoryMiB, available/nginxMemoryMiB)
	}
	return nil
}

func checkNginxValidationMemory(info []byte, sites int) error {
	return checkNginxPolicyMemory(info, nginxValidationPolicy{Scopes: sites, Version: "2.5.2"})
}

func activeNginxBodyScopes(cfg core.WAFConfig) int {
	if cfg.Body == nil {
		return 0
	}
	count := 0
	for _, site := range cfg.Body.Sites {
		if _, active := core.WAFEffectiveBodyPolicy(cfg, site.SiteID); active {
			count++
		}
	}
	return count
}
