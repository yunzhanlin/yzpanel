//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

type intrusionStartupSteadyHealth struct {
	Manager    intrusionRejoinManagerIdentity
	Generation uint32
	ActiveBans int
}

func intrusionStartupSteadyLifetime(manager intrusionRejoinManagerIdentity, ledger intrusionStartupRestartLedger) (bool, error) {
	claim, scope := ledger.Claim, ledger.Scope
	ticks, err := strconv.ParseUint(manager.Start, 10, 64)
	if err != nil || manager.ControlGroup != scope.Cgroup || manager.InvocationID == scope.OldInvocation ||
		claim.BootID != scope.BootID || claim.NetNS != scope.NetNS {
		return false, errors.New("永久启动当前服务与原受管启动范围不符")
	}
	sameProcess := manager.PID == strconv.FormatUint(uint64(claim.PID), 10) && ticks == claim.Start
	if manager.InvocationID == claim.InvocationID && sameProcess {
		return false, nil
	}
	if manager.InvocationID == claim.InvocationID || sameProcess || ticks <= claim.Start {
		return false, errors.New("永久启动当前服务生命期与原接收记录冲突")
	}
	return true, nil
}

// A later permanent process uses the original on-disk definition and has no
// handoff credentials. The old receipt does not authenticate its process or
// current bans. Both are sampled again under the original recovery lock.
func (s *Service) observeIntrusionStartupSteadyHealth(ctx context.Context, g intrusionBackendGuard, archive intrusionStartupArchivedReplacement) (out intrusionStartupSteadyHealth, err error) {
	ledger := archive.ledger
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	var host unix.Stat_t
	if err != nil || string(boot) != plan.BootID+"\n" || ledger.Scope.BootID != plan.BootID ||
		unix.Stat("/proc/1/ns/net", &host) != nil || host.Ino != g.Protection.NetNS || host.Ino != intrusionTargetNetNS() {
		return out, errors.New("永久启动终态缺原主机启动和网络命名空间")
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return out, err
	}
	defer channel.Close()
	generation, err := channel.generation(ctx)
	if err != nil {
		return out, err
	}

	current, err := s.observeIntrusionBackend(ctx)
	if err != nil || !intrusionRejoinedStaticEqual(plan.Observation, current) {
		return out, errors.Join(errors.New("永久启动后的实际动作、配置或SSH监听与原范围不同"), err)
	}
	manager, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil {
		return out, err
	}
	later, err := intrusionStartupSteadyLifetime(manager, ledger)
	if err != nil {
		return out, err
	}
	live := func() error {
		if _, err := s.intrusionOriginalProcessGone(strconv.FormatUint(uint64(ledger.Scope.OldPID), 10),
			strconv.FormatUint(ledger.Scope.OldStart, 10)); err != nil {
			return err
		}
		if later {
			if _, err := s.intrusionOriginalProcessGone(strconv.FormatUint(uint64(ledger.Claim.PID), 10),
				strconv.FormatUint(ledger.Claim.Start, 10)); err != nil {
				return err
			}
		}
		owner, err := s.intrusionStartupDefinitionOwner(ctx)
		if err != nil || owner != ledger.Restart.ManagerOwner {
			return errors.Join(errors.New("永久启动当前systemd主体改变"), err)
		}
		raw, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
		if err != nil {
			return err
		}
		view, err := decodeIntrusionStartupRunningDefinition(raw, g.Startup, manager.PID, manager.InvocationID, true)
		if err != nil || view.Kind != "steady" || view.Dirty {
			return errors.Join(errors.New("永久启动当前定义未加载或与原定义不同"), err)
		}
		if err = s.requireIntrusionStartupLauncherProcess(manager.PID, g.Startup); err != nil {
			return err
		}
		if err = s.requireStartupHandoffCredentials(ctx, owner, g.Startup, "stock"); err != nil {
			return err
		}
		if err = s.intrusionStartupDefinitionIdle(ctx, owner); err != nil {
			return err
		}
		again, err := s.readIntrusionRejoinManager(ctx, current)
		if err != nil || again != manager {
			return errors.Join(errors.New("永久启动观察期间当前服务身份改变"), err)
		}
		return nil
	}
	if err = live(); err != nil {
		return out, err
	}
	// Exact native ENOENT for the originally owned table in addition to the
	// full actual two-family iptables-nft and nftables policy comparison.
	native, err := channel.observeStartupProtectionOrigin(ctx, archive.native, archive.model, generation)
	if err != nil || !native.Table.AbsenceConfirmed || native.Table.Present {
		return out, errors.Join(errors.New("永久启动后的原临时表仍存在或缺原生缺失证明"), err)
	}
	kernel, err := s.sampleIntrusionBackendKernelPair(ctx, plan, current)
	if err != nil {
		return out, err
	}
	timing, err := json.Marshal(current.Timing)
	if err != nil {
		return out, err
	}
	rows, err := intrusionLiveBansDecode(timing, current.Legacy.PID, current.Legacy.ProcessStart)
	if err != nil {
		return out, err
	}
	bans := make([]netip.Addr, 0, len(rows))
	for _, row := range rows {
		bans = append(bans, row.Address)
	}
	phase, err := inspectIntrusionBackendPhaseKernel(g, kernel.SaveIPv4, kernel.SaveIPv6, kernel.NftRuleset, kernel.NftTables, bans, "staged")
	if err != nil || phase.TargetPresent {
		return out, errors.Join(errors.New("永久启动当前封禁或原范围外规则未保持"), err)
	}
	if err = live(); err != nil {
		return out, err
	}
	after, err := channel.generation(ctx)
	if err != nil || after != generation || ctx.Err() != nil {
		return out, errors.Join(errors.New("永久启动核验期间内核代次改变"), err, ctx.Err())
	}
	return intrusionStartupSteadyHealth{manager, generation, len(bans)}, nil
}
