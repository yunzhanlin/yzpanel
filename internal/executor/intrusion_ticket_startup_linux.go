//go:build linux

package executor

import (
	"context"
	"errors"
	"strings"
	"time"

	"local/panel/internal/core"
)

// Zero preserves every existing plan's bytes and does not silently add a
// command to an old process. Only an explicitly sealed format-4 plan may
// select the new, fixed read-only ABI; no normal prepare caller enables it.
func intrusionStartupTicketProfile(p *intrusionStartupPlan) error {
	if p == nil || p.Format < 1 || p.Format > 4 || p.TicketMetadata != 0 && (p.Format != 4 || p.TicketMetadata != 1) {
		return errors.New("当前票据查询不是已知原启动计划能力")
	}
	return nil
}

func intrusionStartupSteadyImagesForPlan(p *intrusionStartupPlan) (out [2]hardeningJournalFile, err error) {
	if err = intrusionStartupTicketProfile(p); err != nil {
		return out, err
	}
	out = intrusionStartupSteadyImages()
	if p.TicketMetadata == 0 {
		return out, nil
	}
	base, ok := strings.CutSuffix(intrusionJournalTimeGuardScript, "\n\nif __name__ == \"__main__\":\n    start_managed_server()\n")
	if !ok {
		return out, errors.New("票据永久启动器缺固定单一入口")
	}
	out[0].Data = []byte(base + "\n\n" + intrusionCurrentTicketProbeScript +
		"\n\nif __name__ == \"__main__\":\n    install_current_ticket_metadata_query()\n    start_managed_server()\n")
	return out, nil
}

func intrusionStartupTargetSteadyFormat(p *intrusionStartupPlan) (int, error) {
	if intrusionStartupTicketProfile(p) != nil || p.Format != 4 {
		return 0, errors.New("目标永久意图缺原格式4已知票据能力")
	}
	return 2 + p.TicketMetadata, nil
}

func intrusionStartupSteadyImagesForIntent(base intrusionStartupSteadyIntent) ([2]hardeningJournalFile, error) {
	if base.Format == 1 && base.TargetRecordsSHA256 == "" || base.Format == 2 && intrusionBackendDigestValid(base.TargetRecordsSHA256) {
		return intrusionStartupSteadyImages(), nil
	}
	if base.Format == 3 && intrusionBackendDigestValid(base.TargetRecordsSHA256) {
		return intrusionStartupSteadyImagesForPlan(&intrusionStartupPlan{Format: 4, TicketMetadata: 1})
	}
	return [2]hardeningJournalFile{}, errors.New("永久意图不是原已知图像版本")
}

// Fixed read-only command, exactly one fresh challenge and no retry. Its
// caller still authenticates the original guard, actual service/PIDFD/socket,
// loaded definition and full native coverage around this observation.
func (s *Service) readIntrusionCurrentTickets(ctx context.Context, g intrusionBackendGuard, manager intrusionRejoinManagerIdentity) (out intrusionCurrentTicketObservation, err error) {
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if s.Config.Inspect == nil || intrusionStartupTicketProfile(g.Startup) != nil || g.Startup.Format != 4 || g.Startup.TicketMetadata != 1 || g.Protection == nil {
		return out, errors.New("原启动计划未明确包含当前票据只读能力")
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	var current intrusionBackendObservation
	current.Legacy.PID, current.Legacy.ProcessStart = manager.PID, manager.Start
	if err != nil || p.BootID != g.Startup.BootID || g.Protection.NetNS == 0 || !intrusionRejoinManagerValid(manager, current) {
		return out, errors.Join(errors.New("当前票据查询缺原准备与完整期望进程"), err)
	}
	before, err := intrusionCurrentClock()
	if err != nil {
		return out, err
	}
	wall := time.Now().UnixNano()
	nonce := core.ID()
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	raw, err := s.Config.Inspect(bounded, "/usr/bin/fail2ban-client", "get", "sshd", "panel-current-tickets", nonce)
	if err != nil {
		return out, err
	}
	after, err := intrusionCurrentClock()
	if err != nil || bounded.Err() != nil {
		return out, errors.Join(err, bounded.Err())
	}
	return decodeIntrusionCurrentTicketMetadata([]byte(raw), nonce, manager, p.BootID, g.Protection.NetNS,
		intrusionCurrentTicketWindow{wall, time.Now().UnixNano(), before, after})
}
