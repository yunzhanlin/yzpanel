//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

// A CURRENT target observation, not a dispatch ACK or a migration terminal.
// It deliberately cannot be passed to the legacy replacement cleanup API.
type intrusionStartupTargetCoverage struct {
	Format             int      `json:"format"`
	State              string   `json:"state"`
	GuardSHA256        string   `json:"guard_sha256"`
	ClaimSHA256        string   `json:"claim_sha256"`
	DecisionSHA256     string   `json:"decision_sha256,omitempty"`
	AcceptedSHA256     string   `json:"accepted_sha256,omitempty"`
	LoadedSHA256       string   `json:"loaded_sha256,omitempty"`
	FactorySHA256      string   `json:"factory_sha256"`
	Generation         uint32   `json:"generation"`
	PID                string   `json:"pid"`
	Start              string   `json:"start"`
	ActiveAddresses    []string `json:"active_addresses"`
	TargetPresent      bool     `json:"target_present"`
	TargetPolicySHA256 string   `json:"target_policy_sha256"`
	RulesetSHA256      string   `json:"ruleset_sha256"`
	DirectorySHA256    string   `json:"directory_sha256"`
	MutationAuthorized bool     `json:"mutation_authorized"`
}

func qualifyIntrusionStartupTargetKernel(g intrusionBackendGuard, sample intrusionBackendKernelObservation, bans []netip.Addr) (intrusionBackendPhaseKernel, error) {
	// This keeps ALL original unowned SAVE/native policy/handle checks, and
	// requires the old chains to be retired and exact dual-stack target cover.
	out, err := inspectIntrusionBackendPhaseKernel(g, sample.SaveIPv4, sample.SaveIPv6, sample.NftRuleset, sample.NftTables, bans, "persisted")
	if err != nil || !out.TargetPresent {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	table := func(raw []byte) ([]byte, error) {
		var doc map[string][]map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		for _, item := range doc["nftables"] {
			var fields map[string]json.RawMessage
			if item["table"] == nil {
				continue
			}
			if err := json.Unmarshal(item["table"], &fields); err != nil {
				return nil, err
			}
			var family, name string
			if json.Unmarshal(fields["family"], &family) != nil || json.Unmarshal(fields["name"], &name) != nil {
				return nil, errors.New("目标表声明不完整")
			}
			if family == "inet" && name == p.TargetPolicy.Table {
				return json.Marshal(fields)
			}
		}
		return nil, errors.New("目标表声明缺失")
	}
	a, err := table(sample.NftRuleset)
	if err != nil {
		return out, err
	}
	b, err := table(sample.NftTables)
	if err != nil || !bytes.Equal(a, b) {
		return out, errors.New("目标完整规则集和目录的表身份不一致")
	}
	return out, nil
}

func qualifyIntrusionStartupTargetPair(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger,
	first, second intrusionStartupReplacementProof, a, b intrusionBackendPhaseLive,
	k1, k2 intrusionBackendKernelObservation, generation uint32) (out intrusionStartupTargetCoverage, err error) {
	return qualifyIntrusionStartupTargetPairForFormat(g, guard, ledger, first, second, a, b, k1, k2, generation, 3)
}

// The format is selected by a fixed protocol wrapper, never a request field.
// Format 4 additionally requires its original decision/load records in that
// wrapper. Neither result authorizes mutation or substitutes for a terminal.
func qualifyIntrusionStartupTargetPairForFormat(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger,
	first, second intrusionStartupReplacementProof, a, b intrusionBackendPhaseLive,
	k1, k2 intrusionBackendKernelObservation, generation uint32, format int) (out intrusionStartupTargetCoverage, err error) {
	canonical, err := intrusionBackendGuardEncode(g)
	if err != nil || !bytes.Equal(canonical, guard) {
		return out, errors.New("目标观察不是同一原守卫字节")
	}
	if (format != 3 && format != 4) || g.Startup == nil || g.Startup.Format != format || g.Protection == nil || generation == 0 || generation >= ^uint32(0)-1 ||
		!intrusionStartupRestartScopeValid(ledger.Scope) || !ledger.ClaimPin.Exists || !ledger.RestartPin.Exists ||
		!intrusionBackendDigestValid(ledger.ClaimPin.SHA256) || !core.ValidID(first.Nonce) || !core.ValidID(second.Nonce) || first.Nonce == second.Nonce ||
		ledger.Scope != intrusionStartupHandoffIdentity(g, guard, ledger.Scope.ModelSHA, ledger.Scope.OriginSHA) {
		return out, errors.New("目标替换观察缺原守卫、原接收或稳定范围")
	}
	if generation <= g.Protection.BeforeGeneration {
		return out, errors.New("目标观察代次没有越过原临时保护创建")
	}
	claimRaw, err := json.Marshal(ledger.Claim)
	if err != nil {
		return out, err
	}
	restartRaw, err := json.Marshal(ledger.Restart)
	if err != nil {
		return out, err
	}
	claim, scope := ledger.Claim, ledger.Scope
	if claim.Format != 1 || claim.BootID != scope.BootID || claim.NetNS != scope.NetNS ||
		claim.Start <= scope.OldStart || claim.InvocationID == scope.OldInvocation || !core.ValidID(claim.InvocationID) || claim.InvocationID == strings.Repeat("0", 32) ||
		claim.CapsuleSHA != ledger.CapsulePin.SHA256 || claim.RestartSHA != ledger.RestartPin.SHA256 ||
		ledger.ClaimPin.SHA256 != hardeningJournalDigest(append(claimRaw, '\n')) ||
		ledger.RestartPin.SHA256 != hardeningJournalDigest(append(restartRaw, '\n')) || ledger.Restart.Format != 1 ||
		ledger.Restart.CapsuleSHA != ledger.CapsulePin.SHA256 || !intrusionBackendDigestValid(ledger.CapsulePin.SHA256) ||
		ledger.Capsule.Format != 1 || ledger.Capsule.Scope != scope || !intrusionStartupBusOwnerPattern.MatchString(ledger.Restart.ManagerOwner) ||
		ledger.Restart.ArmedBoottime < scope.IssuedBoottime || ledger.Restart.ArmedBoottime >= scope.Deadline {
		return out, errors.New("目标原接收、启动意图及胶囊绑定不完整")
	}
	for _, proof := range []intrusionStartupReplacementProof{first, second} {
		raw, e := json.Marshal(proof)
		if e != nil {
			return out, e
		}
		if _, e = intrusionStartupReplacementProofDecode(raw, ledger, proof.Nonce); e != nil {
			return out, e
		}
	}
	if second.Boottime < first.Boottime || second.WallNS < first.WallNS || !reflect.DeepEqual(first.Rows, second.Rows) || !reflect.DeepEqual(a, b) {
		return out, errors.New("目标观察期间实际票据、精确期限、运行配方或完整磁盘图像改变")
	}
	bans, err := intrusionStartupReplacementActiveAddresses(first)
	if err != nil {
		return out, err
	}
	slices.SortFunc(bans, func(a, b netip.Addr) int { return a.Compare(b) })
	again, err := intrusionStartupReplacementActiveAddresses(second)
	slices.SortFunc(again, func(a, b netip.Addr) int { return a.Compare(b) })
	if err != nil || !slices.Equal(bans, again) {
		return out, errors.New("目标观察跨越封禁到期或成员变化")
	}
	out, err = qualifyIntrusionStartupTargetRuntimeKernel(g, strconv.FormatUint(uint64(ledger.Claim.PID), 10), strconv.FormatUint(ledger.Claim.Start, 10), a, b, k1, k2, bans, generation)
	if err != nil {
		return out, err
	}
	out.ClaimSHA256 = ledger.ClaimPin.SHA256
	return out, nil
}

// Exact target runtime/disk/kernel checks shared by the original recipient
// and a separately authenticated later permanent process. No handoff identity
// or original claim is assigned by this helper.
func qualifyIntrusionStartupTargetRuntimeKernel(g intrusionBackendGuard, pid, start string, a, b intrusionBackendPhaseLive,
	k1, k2 intrusionBackendKernelObservation, bans []netip.Addr, generation uint32,
) (out intrusionStartupTargetCoverage, err error) {
	if g.Protection == nil || generation <= g.Protection.BeforeGeneration || generation >= ^uint32(0)-1 || !reflect.DeepEqual(a, b) {
		return out, errors.New("目标当前运行和内核双样本范围不同")
	}
	guard, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return out, err
	}
	if _, err = intrusionBackendGuardDecode(guard); err != nil {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	actions, err := json.Marshal(a.Actions)
	if err != nil {
		return out, err
	}
	if _, err = intrusionBackendPhaseActionsForProcess(actions, p, "persisted", pid, start); err != nil {
		return out, err
	}
	wire, err := json.Marshal(a.Timing)
	if err != nil {
		return out, err
	}
	rows, err := intrusionLiveBansDecode(wire, pid, start)
	if err != nil || a.Timing.Version != p.Observation.Legacy.Version || len(rows) != len(bans) {
		return out, errors.New("目标实际票据来源与新接收进程不符")
	}
	for i, row := range rows {
		if row.Address != bans[i] {
			return out, errors.New("目标完整运行读取与精确票据的地址范围不同")
		}
	}
	if !reflect.DeepEqual(a.Factory, p.TargetFactoryFile) || intrusionBackendPhaseTree(p, a.Configuration, "persisted") != nil {
		return out, errors.New("目标替换尚未具有原确定的完整磁盘图像")
	}
	settings := p.Observation.Settings
	identity, err := intrusionBackendTargetDiskIdentity(a.Dump, intrusionRuntimeState{Policy: p.TargetPolicy, Recipe: a.Actions.Recipes[0], FilterMetadata: p.Observation.FilterMetadata, JournalMatch: p.Observation.JournalMatch}, settings)
	if err != nil || identity != p.DiskProjectionSHA256 {
		return out, errors.New("目标替换磁盘配置不是原准备投影")
	}
	x, err := qualifyIntrusionStartupTargetKernel(g, k1, bans)
	if err != nil {
		return out, err
	}
	y, err := qualifyIntrusionStartupTargetKernel(g, k2, bans)
	if err != nil {
		return out, err
	}
	h1, err := intrusionBackendUnownedNft(k1.NftRuleset)
	if err != nil {
		return out, err
	}
	h2, err := intrusionBackendUnownedNft(k2.NftRuleset)
	if err != nil || h1 != h2 || x.TargetPresent != y.TargetPresent || x.TargetSHA256 != y.TargetSHA256 ||
		x.OldIPv4.PolicySHA256 != y.OldIPv4.PolicySHA256 || x.OldIPv6.PolicySHA256 != y.OldIPv6.PolicySHA256 {
		return out, errors.New("目标双采样的完整内核策略、目标句柄或集合改变")
	}
	d1, err := intrusionDirectoryObservedIdentity(k1.NftTables, p.TargetPolicy.Table, false)
	if err != nil {
		return out, err
	}
	d2, err := intrusionDirectoryObservedIdentity(k2.NftTables, p.TargetPolicy.Table, false)
	if err != nil || d1 != d2 {
		return out, errors.New("目标双采样的完整目录或句柄改变")
	}
	addresses := make([]string, len(bans))
	for i, addr := range bans {
		addresses[i] = addr.String()
	}
	return intrusionStartupTargetCoverage{Format: 1, State: "current_target_observed", GuardSHA256: hardeningJournalDigest(guard),
		Generation: generation, PID: pid, Start: start, ActiveAddresses: addresses, TargetPresent: x.TargetPresent, TargetPolicySHA256: x.TargetSHA256, RulesetSHA256: h2, DirectorySHA256: d2}, nil
}

func (s *Service) readIntrusionStartupTargetFactory(g intrusionBackendGuard, guard []byte) (string, error) {
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil && g.Startup != nil && g.Startup.Format == 4 && g.Startup.TicketMetadata == 1 {
		parent, e := s.intrusionFactoryStateParent()
		if e != nil {
			return "", errors.Join(err, e)
		}
		_, absent := parent.Lstat(intrusionFactoryTransitionDirectory)
		parent.Close()
		if errors.Is(absent, os.ErrNotExist) {
			return s.intrusionRetiredFactoryFingerprint(g, guard)
		}
	}
	if err != nil || status.State != "target" || !status.ForwardIntent || !status.ForwardObserved || status.RecoveryJobID != "" || status.ObserverArmSHA256 != "" || g.Startup != nil && g.Startup.Format == 4 && !status.ForwardOwned {
		return "", errors.Join(errors.New("当前目标缺原完整配置变更确认或已有恢复"), err)
	}
	root, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		return "", err
	}
	defer root.Close()
	names := []string{"plan.json", "forward.intent.json", "forward.observed.json"}
	if g.Startup != nil && g.Startup.Format == 4 {
		names = append(names, "forward.stage.json")
	}
	pins := make([]intrusionRejoinPin, len(names))
	for i, leaf := range names {
		_, pin, e := intrusionRejoinRead(root, leaf, leaf, 48<<10)
		if e != nil || !pin.Exists || pin.Mode != 0600 {
			return "", errors.New("目标配置原图像或记录身份改变")
		}
		pins[i] = pin
	}
	raw, err := json.Marshal(pins)
	return hardeningJournalDigest(raw), err
}

// Package-only observation for the future target reconciler. There is no
// native/file mutation, implicit replay, guard closure or public RPC here.
// The original protection reader supplies a verified sample with only its
// EXACT owned temporary table removed; every other object remains checked.
func (s *Service) observeIntrusionStartupTargetCoverage(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	c *intrusionNftCAS, ledger intrusionStartupRestartLedger,
	readKernel func(context.Context, uint32) (intrusionBackendKernelObservation, error)) (out intrusionStartupTargetCoverage, err error) {
	return s.observeIntrusionStartupTargetCoverageWithLoad(ctx, lock, g, guard, c, ledger, readKernel, nil)
}

func (s *Service) observeIntrusionStartupTargetCoverageWithLoad(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte,
	c *intrusionNftCAS, ledger intrusionStartupRestartLedger,
	readKernel func(context.Context, uint32) (intrusionBackendKernelObservation, error), loaded *intrusionStartupTargetConsumptionRecords) (out intrusionStartupTargetCoverage, err error) {
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	format := 3
	if loaded != nil {
		format = 4
	}
	if c == nil || readKernel == nil || g.Startup == nil || g.Startup.Format != format || g.Protection == nil ||
		c.ns != g.Protection.NetNS || c.ns != ledger.Scope.NetNS || c.ns != intrusionTargetNetNS() {
		return out, errors.New("目标观察缺原网络范围或固定完整读取")
	}
	var originalView *intrusionStartupLoadedTargetView
	boundary := func() (string, error) {
		if err := s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
			return "", err
		}
		if loaded != nil {
			fresh, e := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
			if e != nil || !reflect.DeepEqual(fresh, *loaded) {
				return "", errors.New("目标联合观察期间原决定、消费或加载记录改变")
			}
		}
		files, _, err := s.intrusionStartupFileRoot(g, false)
		if err != nil {
			return "", err
		}
		defer files.Close()
		definition, _, err := intrusionBackendOpenPrivate(files, intrusionStartupDefinitionDirectory, false)
		if err != nil {
			return "", err
		}
		defer definition.Close()
		handoff, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupHandoffDirectory, false)
		if err != nil {
			return "", err
		}
		defer handoff.Close()
		control, err := s.openIntrusionStartupFileControl(lock, g, guard, false)
		if err != nil {
			return "", err
		}
		defer control.Close()
		fresh, err := control.readStartupReplacementLedger(definition, handoff)
		if err != nil || !reflect.DeepEqual(fresh, ledger) {
			return "", errors.New("目标观察的原交接记录或接收身份改变")
		}
		if loaded != nil {
			view, err := s.readIntrusionStartupLoadedTargetView(ctx, lock, g, guard, ledger)
			if err != nil {
				return "", err
			}
			if originalView != nil && !reflect.DeepEqual(*originalView, view) {
				return "", errors.New("目标完整观察期间文件交换位置或服务定义改变")
			}
			originalView = &view
		} else {
			if _, err = control.projectionForPublication(); err != nil {
				return "", err
			}
			if _, err = s.readIntrusionStartupReplacementRuntime(ctx, g, ledger, false); err != nil {
				return "", err
			}
		}
		return s.readIntrusionStartupTargetFactory(g, guard)
	}
	factory, err := boundary()
	if err != nil {
		return out, err
	}
	generation, err := c.generation(ctx)
	if err != nil {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	pid, start := strconv.FormatUint(uint64(ledger.Claim.PID), 10), strconv.FormatUint(ledger.Claim.Start, 10)
	a, err := s.observeIntrusionBackendPhaseForProcess(ctx, p, "persisted", nil, pid, start)
	if err != nil {
		return out, err
	}
	first, err := s.readIntrusionStartupReplacementProof(ctx, ledger)
	if err != nil {
		return out, err
	}
	k1, err := readKernel(ctx, generation)
	if err != nil {
		return out, err
	}
	k2, err := readKernel(ctx, generation)
	if err != nil {
		return out, err
	}
	second, err := s.readIntrusionStartupReplacementProof(ctx, ledger)
	if err != nil {
		return out, err
	}
	b, err := s.observeIntrusionBackendPhaseForProcess(ctx, p, "persisted", nil, pid, start)
	if err != nil {
		return out, err
	}
	if loaded == nil {
		out, err = qualifyIntrusionStartupTargetPair(g, guard, ledger, first, second, a, b, k1, k2, generation)
	} else {
		out, err = qualifyIntrusionStartupLoadedTargetPair(g, guard, ledger, *loaded, first, second, a, b, k1, k2, generation)
	}
	if err != nil {
		return out, err
	}
	again, err := boundary()
	if err != nil || again != factory {
		return out, errors.New("目标观察期间原配置变更记录改变")
	}
	end, err := c.generation(ctx)
	if err != nil || end != generation {
		return out, errors.New("目标观察跨越原内核代次")
	}
	out.FactorySHA256 = factory
	return out, ctx.Err()
}
