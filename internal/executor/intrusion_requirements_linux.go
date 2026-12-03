//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"local/panel/internal/core"
)

type intrusionActionSupportError struct {
	legacy bool
}

func (e *intrusionActionSupportError) Error() string {
	if e.legacy {
		return "当前 SSH 防护使用旧的 iptables 动作，需要先完成保留现有封禁的受控迁移；未切换动作或重启服务"
	}
	return "当前 SSH 防护动作不属于唯一受支持的 nftables 动作；未替换或移除其他动作"
}

func (s *Service) intrusionRequirements(ctx context.Context) core.IntrusionRequirements {
	out := core.IntrusionRequirements{Format: 1, ImplementationVersion: core.IntrusionAppVersion, CheckedAt: core.Now(), State: "unknown", Code: "unverified", Detail: "本机安装条件未完整核对，请检查 SSH、Fail2ban 和防火墙状态后重新读取"}
	if ctx.Err() != nil {
		return out
	}
	lock, err := s.intrusionObservationLock()
	if err != nil {
		out.Code, out.Detail = "transaction-unverified", "防入侵事务或目录状态尚未核对，不能确认安装条件"
		return out
	}
	if lock != nil {
		defer lock.Close()
	}
	if err := s.intrusionJournalRequireClosed(); err != nil {
		out.Code, out.Detail = "transaction-unverified", "防入侵原事务尚未完整闭合，请先核对恢复状态"
		return out
	}
	_, runtimeErr := s.readIntrusionMutationRuntime(ctx)
	// An observation must not publish even a previous rejection if its anchor
	// changed or another transaction appeared while it read the host.
	if s.intrusionObservationLockCurrent(lock) != nil || s.intrusionJournalRequireClosed() != nil {
		out.Code, out.Detail = "transaction-unverified", "检查期间防入侵事务状态发生变化，请重新读取"
		return out
	}
	if errors.Is(runtimeErr, errIntrusionLegacyFail2ban) {
		out.State, out.Code, out.Detail = "blocked", "unsupported-fail2ban-version", runtimeErr.Error()
		return out
	}
	if runtimeErr != nil {
		var action *intrusionActionSupportError
		if errors.As(runtimeErr, &action) {
			out.State, out.Code, out.Detail = "blocked", "unsupported-action", action.Error()
			if action.legacy {
				out.Code = "legacy-iptables"
				out.Migration = s.inspectIntrusionMigration(ctx, lock)
				if s.intrusionObservationLockCurrent(lock) != nil || s.intrusionJournalRequireClosed() != nil {
					out.State, out.Code, out.Migration = "unknown", "transaction-unverified", nil
					out.Detail = "迁移检查期间事务状态改变，请重新读取"
				}
			}
		}
		return out
	}
	out.State, out.Code = "passed", "supported-runtime"
	out.Detail = "已核对当前 SSH 监听、Fail2ban 日志后端、实际限额及 nftables 防护范围；安装时仍会重新核对，应用包和面板版本须另行验证"
	return out
}

// The ephemeral comparison plan is never stored or used as dispatch input.
// A successful observation still requires a new original-job mutation guard.
func (s *Service) inspectIntrusionMigration(ctx context.Context, lock *os.File) *core.IntrusionMigrationRequirements {
	startupChecked := false
	out := &core.IntrusionMigrationRequirements{StartupChecked: &startupChecked, Detail: "旧防护配置尚未完整核对，请检查 Fail2ban 配置及 SSH 实际监听后重试"}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || !hardeningBootID.MatchString(strings.TrimSuffix(string(boot), "\n")) || string(boot) != strings.TrimSpace(string(boot))+"\n" {
		return out
	}
	before, err := s.observeIntrusionBackend(ctx)
	if err != nil {
		return out
	}
	plan, err := intrusionBackendPlanDerive(intrusionBackendPlan{Format: 1, ID: core.ID(), StartedAt: core.Now(), BootID: strings.TrimSpace(string(boot)), Observation: before})
	if err != nil {
		return out
	}
	out.ConfigurationChecked = true
	out.Detail = "旧配置及迁移目标已核对，当前封禁与内核规则尚未完整核对，请检查防火墙后重试"
	if _, err = s.sampleIntrusionBackendKernelPair(ctx, plan, before); err != nil {
		return out
	}
	out.KernelChecked = true
	out.Detail = "旧配置与防火墙规则已核对，服务启动定义尚未通过检查。请核对已有托管或自定义启动配置；未覆盖配置、切换防护或重启服务"
	startupErr := s.inspectIntrusionMigrationStartup(ctx, before.Legacy.PID)
	after, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || !bytes.Equal(boot, after) || ctx.Err() != nil || s.intrusionObservationLockCurrent(lock) != nil || s.intrusionJournalRequireClosed() != nil {
		out.ConfigurationChecked = false
		out.KernelChecked = false
		out.Detail = "迁移检查期间主机或事务状态改变，请重新检查"
		return out
	}
	if startupErr != nil {
		return out
	}
	startupChecked = true
	out.Detail = "旧配置、迁移目标、两轮封禁与内核规则及服务启动定义已核对。受控迁移入口仍待启用，迁移时会重新检查"
	return out
}

func (s *Service) intrusionRequirementsRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/software/intrusion-prevention/requirements", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, s.intrusionRequirements(r.Context()))
	})
}
