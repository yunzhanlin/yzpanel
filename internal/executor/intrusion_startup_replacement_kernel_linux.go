//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"local/panel/internal/core"
)

type intrusionStartupReplacementKernel struct {
	Generation      uint32   `json:"generation"`
	ClaimSHA256     string   `json:"claim_sha256"`
	ActiveAddresses []string `json:"active_addresses"`
	RulesetSHA256   string   `json:"ruleset_sha256"`
	DirectorySHA256 string   `json:"directory_sha256"`
	IPv4SHA256      string   `json:"ipv4_sha256"`
	IPv6SHA256      string   `json:"ipv6_sha256"`
}

func intrusionStartupReplacementActiveAddresses(p intrusionStartupReplacementProof) ([]netip.Addr, error) {
	bans := make([]netip.Addr, 0, len(p.Rows))
	for _, ticket := range p.Rows {
		if ticket.Duration != -1 {
			end, err := intrusionStartupTicketEndNS(ticket.End)
			if err != nil {
				return nil, err
			}
			if end <= uint64(p.WallNS) {
				continue
			}
		}
		addr, err := netip.ParseAddr(ticket.IP)
		if err != nil {
			return nil, err
		}
		bans = append(bans, addr)
	}
	return bans, nil
}

// The sample must contain both qualified iptables-nft SAVE views and the
// actual nft JSON. Exact legacy rejects without a first INPUT jump to them,
// wrong ports, or extra addresses do not establish replacement coverage.
func qualifyIntrusionStartupReplacementKernel(sample intrusionBackendKernelObservation, ports []int, bans []netip.Addr, migrationTable string) (out intrusionStartupReplacementKernel, err error) {
	v4, err := inspectIntrusionLegacySave(sample.SaveIPv4, "ip", ports, bans, "active")
	if err != nil {
		return out, err
	}
	v6, err := inspectIntrusionLegacySave(sample.SaveIPv6, "ip6", ports, bans, "active")
	if err != nil {
		return out, err
	}
	out.RulesetSHA256, err = intrusionBackendRulesetIdentity(sample.NftRuleset, migrationTable, v4, v6)
	if err != nil {
		return out, err
	}
	out.DirectorySHA256, err = intrusionDirectoryIdentity(sample.NftTables, migrationTable)
	if err != nil {
		return out, err
	}
	out.IPv4SHA256, out.IPv6SHA256 = v4.PolicySHA256, v6.PolicySHA256
	out.ActiveAddresses = make([]string, 0, len(bans))
	for _, addr := range bans {
		out.ActiveAddresses = append(out.ActiveAddresses, addr.String())
	}
	return out, nil
}

func (s *Service) observeIntrusionStartupReplacementCoverage(
	ctx context.Context,
	c *intrusionNftCAS,
	ledger intrusionStartupRestartLedger,
	ports []int,
	migrationTable string,
	boundary func(context.Context) error,
	readKernel func(context.Context, uint32) (intrusionBackendKernelObservation, error),
) (out intrusionStartupReplacementKernel, err error) {
	if !ledger.ClaimPin.Exists || c == nil || c.ns != ledger.Scope.NetNS || boundary == nil || readKernel == nil {
		return out, errors.New("替换保护核验缺原接收、原网络范围或现行服务边界")
	}
	if err = boundary(ctx); err != nil {
		return out, err
	}
	generation, err := c.generation(ctx)
	if err != nil || generation == ^uint32(0)-1 {
		return out, errors.Join(errors.New("替换保护核验缺稳定内核代次"), err)
	}
	first, err := s.readIntrusionStartupReplacementProof(ctx, ledger)
	if err != nil {
		return out, err
	}
	bans, err := intrusionStartupReplacementActiveAddresses(first)
	if err != nil {
		return out, err
	}
	kernel, err := readKernel(ctx, generation)
	if err != nil {
		return out, err
	}
	out, err = qualifyIntrusionStartupReplacementKernel(kernel, ports, bans, migrationTable)
	if err != nil {
		return out, err
	}
	second, err := s.readIntrusionStartupReplacementProof(ctx, ledger)
	if err != nil {
		return out, err
	}
	again, err := intrusionStartupReplacementActiveAddresses(second)
	if err != nil || !slices.Equal(again, bans) || !reflect.DeepEqual(first.Rows, second.Rows) || first.Nonce == second.Nonce {
		return out, errors.New("内核观察期间替换进程的票据或有效地址范围改变")
	}
	if err = boundary(ctx); err != nil {
		return out, err
	}
	end, err := c.generation(ctx)
	if err != nil || end != generation {
		return out, errors.Join(errors.New("替换保护观察跨越内核代次，未接受混合状态"), err)
	}
	out.Generation, out.ClaimSHA256 = generation, ledger.ClaimPin.SHA256
	return out, ctx.Err()
}

func (s *Service) readIntrusionStartupReplacementRuntime(ctx context.Context, g intrusionBackendGuard, ledger intrusionStartupRestartLedger, promotion bool) (intrusionStartupDefinitionView, error) {
	if g.Startup == nil || (g.Startup.Format != 3 && (g.Startup.Format != 4 || promotion)) || !ledger.ClaimPin.Exists || ledger.Scope.Unit != "fail2ban.service" ||
		ledger.Scope.BootID != g.Startup.BootID || ledger.Scope.NetNS != intrusionTargetNetNS() {
		return intrusionStartupDefinitionView{}, errors.New("替换服务缺现行受管启动和原接收")
	}
	return s.readIntrusionStartupReplacementRuntimeAdmitted(ctx, g, ledger, promotion)
}

// Callers separately admit the legacy protocol or the exact loaded-target
// file/ACK custody. This shared reader never derives that admission from a
// caller-supplied promotion flag or a current systemd definition alone.
func (s *Service) readIntrusionStartupReplacementRuntimeAdmitted(ctx context.Context, g intrusionBackendGuard, ledger intrusionStartupRestartLedger, promotion bool) (intrusionStartupDefinitionView, error) {
	var empty intrusionStartupDefinitionView
	if g.Startup == nil || (g.Startup.Format != 3 && g.Startup.Format != 4) || !ledger.ClaimPin.Exists || ledger.Scope.Unit != "fail2ban.service" ||
		ledger.Scope.BootID != g.Startup.BootID || ledger.Scope.NetNS != intrusionTargetNetNS() {
		return empty, errors.New("替换服务缺原已准入的完整运行范围")
	}
	oldPID := ledger.Scope.OldPID
	old, err := os.ReadFile(s.systemPath("/proc/" + strconv.FormatUint(uint64(oldPID), 10) + "/stat"))
	if err == nil {
		stat, e := parseProcStat(int(oldPID), string(old), uint64(os.Getpagesize()))
		if e != nil || stat.StartTime == ledger.Scope.OldStart {
			return empty, errors.New("替换服务出现时原封禁进程尚未确切退出")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	claim := ledger.Claim
	pid := strconv.FormatUint(uint64(claim.PID), 10)
	start := strconv.FormatUint(claim.Start, 10)
	var process intrusionBackendObservation
	process.Legacy.PID, process.Legacy.ProcessStart = pid, start
	manager, err := s.readIntrusionRejoinManager(ctx, process)
	if err != nil || manager.InvocationID != claim.InvocationID || manager.ControlGroup != ledger.Scope.Cgroup {
		return empty, errors.Join(errors.New("替换服务与原接收进程不同"), err)
	}
	raw, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--all", intrusionStartupProperties)
	if err != nil {
		return empty, err
	}
	view, err := decodeIntrusionStartupReplacementDefinition(raw, g.Startup, claim, promotion)
	if err != nil {
		return empty, err
	}
	if err = s.requireIntrusionStartupLauncherProcess(pid, g.Startup); err != nil {
		return empty, err
	}
	kind := view.Kind
	if kind == "steady" {
		kind = "stock"
	}
	if err = s.requireStartupHandoffCredentials(ctx, ledger.Restart.ManagerOwner, g.Startup, kind); err != nil {
		return empty, err
	}
	return view, s.intrusionStartupDefinitionIdle(ctx, ledger.Restart.ManagerOwner)
}

func (s *Service) requireIntrusionStartupLauncherProcess(pid string, plan *intrusionStartupPlan) error {
	proc := s.systemPath("/proc/" + pid)
	cmd, err := os.ReadFile(proc + "/cmdline")
	if err != nil || !bytes.Equal(cmd, []byte("/usr/bin/python3.11\x00-I\x00-B\x00/"+intrusionStartupLauncher+"\x00")) {
		return errors.New("替换服务的实际启动参数改变")
	}
	exe, err := os.Stat(proc + "/exe")
	if err != nil {
		return err
	}
	st, ok := exe.Sys().(*syscall.Stat_t)
	if !ok || !slices.ContainsFunc(plan.Before.Pins, func(pin intrusionRejoinPin) bool {
		return pin.Label == intrusionStartupPrograms[0] && pin.Device == uint64(st.Dev) && pin.Inode == st.Ino
	}) {
		return errors.New("替换服务实际解释器不是原受管程序")
	}
	return nil
}

func decodeIntrusionStartupReplacementDefinition(raw string, original *intrusionStartupPlan, claim intrusionStartupRestartClaim, promotion bool) (intrusionStartupDefinitionView, error) {
	return decodeIntrusionStartupRunningDefinition(raw, original, strconv.FormatUint(uint64(claim.PID), 10), claim.InvocationID, promotion)
}

func decodeIntrusionStartupRunningDefinition(raw string, original *intrusionStartupPlan, pid, invocation string, promotion bool) (intrusionStartupDefinitionView, error) {
	plan := *original
	plan.Properties = make(map[string]string, len(original.Properties))
	for key, value := range original.Properties {
		plan.Properties[key] = value
	}
	plan.Properties["MainPID"], plan.Properties["InvocationID"] = pid, invocation
	// The most recent stop/reload times are lifecycle observations. Their
	// programs, arguments, exit status and complete field shapes stay fixed.
	for _, line := range strings.Split(raw, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "ExecStop":
			if !intrusionStartupCommand(value, "/usr/bin/fail2ban-client", "stop") {
				return intrusionStartupDefinitionView{}, errors.New("替换服务停止定义已改变")
			}
			plan.Properties[key] = value
		case "ExecReload":
			if !intrusionStartupCommand(value, "/usr/bin/fail2ban-client", "reload") {
				return intrusionStartupDefinitionView{}, errors.New("替换服务重载定义已改变")
			}
			plan.Properties[key] = value
		}
	}
	view, err := intrusionStartupDecodePlanDefinition(raw, &plan)
	if err == nil && view.Kind == "owned" && (!view.Dirty || promotion) {
		return view, nil
	}
	if promotion {
		steady, steadyErr := intrusionStartupDecodeDefinition(raw, plan.Properties)
		if steadyErr == nil && steady.Kind == "owned" && !steady.Dirty {
			steady.Kind = "steady"
			return steady, nil
		}
	}
	return intrusionStartupDefinitionView{}, errors.Join(errors.New("替换服务未运行在原加载定义下"), err)
}

// The current generation can differ from the create ACK because the actual
// replacement changed its own legacy chains. The original marker, handle,
// precise temporary rules and receipt must still agree at the new generation.
func (s *Service) observeIntrusionStartupReplacementProtection(
	ctx context.Context, c *intrusionNftCAS, record, native *os.Root, ledger intrusionStartupRestartLedger,
	p intrusionStartupProtectionModel, migrationTable string, boundary func(context.Context) error, allowAbsent bool,
) (out intrusionStartupReplacementKernel, origin intrusionStartupProtectionOriginSnapshot, err error) {
	if boundary == nil {
		return out, origin, errors.New("替换保护缺原独立恢复边界")
	}
	guard, err := intrusionBackendGuardDecode(p.Guard)
	if err != nil {
		return out, origin, err
	}
	persisted, err := readIntrusionStartupProtectedModel(record, guard, p.Guard)
	if err != nil || !reflect.DeepEqual(persisted, p) {
		return out, origin, errors.Join(errors.New("替换观察缺原完整保护模型"), err)
	}
	scope := ledger.Scope
	if scope.GuardSHA != hardeningJournalDigest(p.Guard) || scope.NetNS != p.Spec.NetNS ||
		scope.BootID != p.Spec.Boot || scope.Job != p.Spec.ID || scope.Attempt != p.Spec.Attempt || scope.Control != p.Spec.Control {
		return out, origin, errors.New("替换服务交接与原临时规则模型不同")
	}
	pins := func() (out [2]intrusionRejoinPin, err error) {
		_, out[0], err = intrusionRejoinRead(record, "model.json", "model.json", intrusionBackendGuardBytes)
		if err != nil {
			return out, err
		}
		_, out[1], err = intrusionRejoinRead(native, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionOriginLeaf, 8192)
		if err != nil || out[0].Mode != 0600 || out[1].Mode != 0600 || out[0].SHA256 != scope.ModelSHA || out[1].SHA256 != scope.OriginSHA {
			return out, errors.Join(errors.New("替换服务缺原模型或创建确认摘要"), err)
		}
		return out, nil
	}
	before, err := pins()
	if err != nil {
		return out, origin, err
	}
	i, raw, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil {
		return out, origin, errors.Join(errors.New("原临时规则意图未绑定原模型"), err)
	}
	read := func(ctx context.Context, generation uint32) (sample intrusionBackendKernelObservation, err error) {
		if generation < i.BeforeGeneration+1 {
			return sample, errors.New("替换后观察代次早于原临时规则创建")
		}
		origin, err = c.observeStartupProtectionOrigin(ctx, native, p, generation)
		if err != nil {
			return sample, err
		}
		if allowAbsent && origin.Table.AbsenceConfirmed {
			return s.readIntrusionBackendKernelSample(ctx, migrationTable)
		}
		matched, err := verifyIntrusionStartupProtectionOriginReceipt(native, p, raw, origin)
		if err != nil || !matched {
			return sample, errors.Join(errors.New("当前临时规则仍需精确匹配原创建标记和句柄"), err)
		}
		sample, err = s.readIntrusionBackendLegacySaves(ctx)
		sample.NftRuleset, sample.NftTables = origin.Shape.RemainingRuleset, origin.Shape.RemainingDirectory
		return sample, err
	}
	out, err = s.observeIntrusionStartupReplacementCoverage(ctx, c, ledger, p.Ports, migrationTable, boundary, read)
	if err != nil {
		return out, origin, err
	}
	after, err := pins()
	if err != nil || after != before || origin.Table.IntentSHA256 != core.Hash(string(raw)) {
		return out, origin, errors.New("替换保护读取期间原模型或创建确认改变")
	}
	return out, origin, nil
}
