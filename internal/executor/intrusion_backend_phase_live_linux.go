//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
)

type intrusionBackendActions struct {
	Format       int                     `json:"format"`
	PID          string                  `json:"pid"`
	ProcessStart string                  `json:"process_start"`
	Version      string                  `json:"version"`
	Actions      []string                `json:"actions"`
	Recipes      []intrusionActionRecipe `json:"recipes"`
}

func intrusionBackendPhaseActionsDecode(raw []byte, p intrusionBackendPlan, phase string) (intrusionBackendActions, error) {
	return intrusionBackendPhaseActionsForProcess(raw, p, phase, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart)
}

// A replacement reader supplies an identity established by the original
// handoff claim. The original preparation is NEVER rewritten to impersonate
// that process; the normal phase reader still uses its original identity.
func intrusionBackendPhaseActionsForProcess(raw []byte, p intrusionBackendPlan, phase, pid, start string) (intrusionBackendActions, error) {
	var out intrusionBackendActions
	if _, err := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); err != nil || !intrusionProcessTicksValid(start) {
		return out, errors.New("交接阶段缺完整进程身份")
	}
	if len(raw) == 0 || len(raw) > 48<<10 || decodeIntrusionV2JSON(raw, &out) != nil || out.Format != 1 || out.PID != pid || out.ProcessStart != start || out.Version != p.Observation.Legacy.Version || len(out.Actions) != len(out.Recipes) {
		return out, errors.New("交接阶段完整动作不属于原服务进程")
	}
	wanted := []string{intrusionLegacyAction, "nftables"}
	switch phase {
	case "cold-before", "cold-target", "cold-restored":
		wanted = []string{intrusionLegacyAction}
	case "staged":
		if slices.Equal(out.Actions, []string{intrusionLegacyAction}) {
			wanted = []string{intrusionLegacyAction}
		}
	case "covered":
	case "retired", "persisted":
		wanted = []string{"nftables"}
	default:
		return out, errors.New("交接阶段不是固定观察状态")
	}
	if !slices.Equal(out.Actions, wanted) {
		return out, errors.New("交接阶段动作库存不完整或含额外动作")
	}
	for i, recipe := range out.Recipes {
		if recipe.Action != wanted[i] {
			return out, errors.New("交接动作声明缺失、重复或顺序未知")
		}
		if recipe.Action == intrusionLegacyAction {
			if !reflect.DeepEqual(recipe, p.Observation.Legacy.Recipe) {
				return out, errors.New("交接期间原完整旧动作或代次改变")
			}
		} else {
			encoded, err := json.Marshal(recipe)
			if err != nil {
				return out, err
			}
			if _, err = intrusionActionRecipeValidate(string(encoded), p.TargetPolicy); err != nil {
				return out, err
			}
			// This is the exact new stock action created by this protocol, not
			// an administrator's alias, replacement or later recovery generation.
			if recipe.Values["nftables"] != "nft" || recipe.Values["chain"] != "<known/chain>" || recipe.Values["banEpoch"] != "0" {
				return out, errors.New("新动作不是原固定目标程序、链属性和首次代次")
			}
		}
	}
	return out, nil
}

type intrusionBackendPhaseLive struct {
	Actions       intrusionBackendActions
	Timing        intrusionLiveBanWire
	Configuration intrusionConfigurationTree
	Factory       hardeningJournalFile
	Dump          []byte
}

// Observe real runtime and disk, including the complete intermediate action
// recipes. No retained address, script or configuration stream is dispatched.
func (s *Service) observeIntrusionBackendPhase(ctx context.Context, p intrusionBackendPlan, phase string) (intrusionBackendPhaseLive, error) {
	return s.observeIntrusionBackendPhaseWithFactoryStage(ctx, p, phase, nil)
}

func (s *Service) observeIntrusionBackendPhaseWithFactoryStage(ctx context.Context, p intrusionBackendPlan, phase string, stage *intrusionFactoryStageBinding) (intrusionBackendPhaseLive, error) {
	return s.observeIntrusionBackendPhaseForProcess(ctx, p, phase, stage, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart)
}

func (s *Service) observeIntrusionBackendPhaseForProcess(ctx context.Context, p intrusionBackendPlan, phase string, stage *intrusionFactoryStageBinding, expectedPID, expectedStart string) (intrusionBackendPhaseLive, error) {
	var out intrusionBackendPhaseLive
	read := s.intrusionReadOnlySession(ctx)
	process, err := read("/usr/bin/systemctl", "show", "fail2ban.service", "--property=MainPID,ActiveState")
	if err != nil {
		return out, err
	}
	pid, err := intrusionFail2banProcess(process)
	if err != nil || pid != expectedPID {
		return out, errors.New("交接阶段原Fail2ban进程改变")
	}
	start, err := intrusionReadProcessStart(read)
	if err != nil || start != expectedStart {
		return out, errors.New("交接阶段原Fail2ban进程生命期改变")
	}
	bounded, done := context.WithTimeout(ctx, 8*time.Second)
	actions, err := s.Config.Inspect(bounded, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, pid, "backend-actions")
	timedOut := bounded.Err() != nil
	done()
	if err != nil || timedOut {
		return out, errors.New("完整交接动作只读查询未完成，未重试")
	}
	out.Actions, err = intrusionBackendPhaseActionsForProcess([]byte(actions), p, phase, expectedPID, expectedStart)
	if err != nil {
		return out, err
	}
	settings, err := intrusionRuntimeLimits(read)
	if err != nil || !reflect.DeepEqual(settings, p.Observation.Settings) {
		return out, errors.New("交接期间原封禁限额改变")
	}
	journal, err := read("/usr/bin/fail2ban-client", "get", "sshd", "journalmatch")
	if err != nil {
		return out, err
	}
	match, err := intrusionRuntimeJournalMatch(journal)
	if err != nil || match != p.Observation.JournalMatch {
		return out, errors.New("交接期间原journal范围改变")
	}
	metadata, err := intrusionReadFilterMetadata(read)
	if err != nil || metadata != p.Observation.FilterMetadata {
		return out, errors.New("交接期间完整过滤器元数据改变")
	}
	max, err := read("/usr/bin/fail2ban-client", "get", "sshd", "maxmatches")
	if err != nil || max != strconv.Itoa(p.Observation.MaxMatches)+"\n" {
		return out, errors.New("交接期间原匹配容量改变")
	}
	ssh, err := read("/usr/sbin/sshd", "-T")
	if err != nil {
		return out, err
	}
	ports, err := intrusionSSHDPorts(ssh)
	if err != nil || !slices.Equal(ports, p.Observation.SSHPorts) {
		return out, errors.New("交接期间SSH配置端口改变")
	}
	listening, err := read("/usr/bin/ss", "-H", "-ltnp")
	if err != nil {
		return out, err
	}
	ports, err = intrusionListeningPorts(listening)
	if err != nil || !slices.Equal(ports, p.Observation.SSHPorts) {
		return out, errors.New("交接期间SSH实际监听改变")
	}
	rows, err := s.readIntrusionLiveBans(ctx, pid, start)
	if err != nil {
		return out, err
	}
	out.Timing = intrusionLiveBanWire{Format: 1, PID: pid, ProcessStart: start, Version: out.Actions.Version, Bans: []string{}}
	for _, row := range rows {
		out.Timing.Bans = append(out.Timing.Bans, row.Address.String()+" \t"+row.StartLabel+" + "+strconv.FormatInt(row.Duration, 10)+" = "+row.EndLabel)
	}
	out.Configuration, err = s.readIntrusionConfigurationTree(ctx)
	if err != nil {
		return out, err
	}
	if stage != nil {
		out.Configuration, err = stage.project(out.Configuration)
		if err != nil {
			return out, err
		}
	}
	files, err := s.intrusionJournalCurrentFiles()
	if err != nil || len(files) != len(p.Observation.ManagedFiles) {
		return out, errors.New("交接期间受管文件库存改变")
	}
	for i, file := range files {
		if !reflect.DeepEqual(hardeningJournalFromBackup(file), p.Observation.ManagedFiles[i]) {
			return out, errors.New("交接期间受管文件改变")
		}
	}
	directory := s.systemPath("/etc/fail2ban/jail.d")
	if err = s.wafOwnedDirectory(directory, false); err != nil {
		return out, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return out, err
	}
	file, err := hardeningReadBackupLimit(root, intrusionFactoryBaseName, filepath.Join(directory, intrusionFactoryBaseName), false, 16<<10)
	root.Close()
	if err != nil {
		return out, err
	}
	out.Factory = hardeningJournalFromBackup(file)
	wantedFactory := p.Observation.FactoryFile
	if phase == "persisted" || phase == "cold-target" {
		wantedFactory = p.TargetFactoryFile
	}
	if !reflect.DeepEqual(out.Factory, wantedFactory) {
		return out, errors.New("交接基础配置不是该阶段的完整原图像")
	}
	if err = intrusionBackendPhaseTree(p, out.Configuration, phase); err != nil {
		return out, err
	}
	bounded, done = context.WithTimeout(ctx, 8*time.Second)
	dump, err := s.Config.Run(bounded, "/usr/bin/python3", "-I", "-B", "-c", intrusionConfigurationDumpScript)
	timedOut = bounded.Err() != nil
	done()
	if err != nil || timedOut || len(dump) > 32<<10 {
		return out, errors.New("交接磁盘完整配置只读测试未完成")
	}
	out.Dump = []byte(dump)
	if phase != "persisted" && phase != "cold-target" {
		if !bytes.Equal(out.Dump, p.Observation.EffectiveDump) {
			return out, errors.New("交接原完整磁盘配置流改变")
		}
	} else {
		recipe := out.Actions.Recipes[0]
		identity := ""
		if phase == "cold-target" {
			// Disk has the fixed target, while the still-running process MUST
			// retain its exact old action. No daemon output is used as a command.
			identity, err = intrusionColdTargetDiskIdentity(p, out.Dump, metadata, match, settings)
		} else {
			live := intrusionRuntimeState{Policy: p.TargetPolicy, Recipe: recipe, FilterMetadata: metadata, JournalMatch: match}
			identity, err = intrusionBackendTargetDiskIdentity(out.Dump, live, settings)
		}
		if err != nil || identity != p.DiskProjectionSHA256 {
			return out, errors.New("交接目标完整磁盘配置不等于原确定投影")
		}
	}
	return out, ctx.Err()
}

// The original backend plan projects its new action properties in sorted
// order. The packaged reader emits declaration order. Compare only this
// already fully validated set as a map; preserve every other command's order,
// original dump bytes and all historical journal/digest contracts unchanged.
func intrusionBackendTargetDiskIdentity(raw []byte, live intrusionRuntimeState, settings map[string]int) (string, error) {
	if _, err := intrusionEffectiveConfigurationDecode(raw, live, settings); err != nil {
		return "", err
	}
	var copy intrusionEffectiveDump
	if err := decodeIntrusionV2JSON(raw, &copy); err != nil {
		return "", err
	}
	for _, cmd := range copy.Commands {
		if len(cmd) == 5 && cmd[0] == "multi-set" && cmd[1] == "sshd" && cmd[2] == "action" && cmd[3] == live.Policy.Action {
			pairs := cmd[4].([]any) // Complete types/uniqueness validated above.
			slices.SortFunc(pairs, func(a, b any) int {
				return strings.Compare(a.([]any)[0].(string), b.([]any)[0].(string))
			})
		}
	}
	encoded, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	comparison, err := intrusionEffectiveConfigurationDecode(encoded, live, settings)
	return comparison.Identity, err
}

func intrusionBackendPhaseTree(p intrusionBackendPlan, current intrusionConfigurationTree, phase string) error {
	if phase != "persisted" && phase != "cold-target" && phase != "cold-restored" {
		if !reflect.DeepEqual(current, p.Observation.Configuration) {
			return errors.New("交接期间完整配置树身份、内容或元数据改变")
		}
		return nil
	}
	if err := intrusionConfigurationTreeValidateAt(current, hardeningJournalFile{}, intrusionJailFile); err != nil {
		return err
	}
	name := "jail.d/" + intrusionFactoryBaseName
	old, ok := p.Observation.Configuration.Entries[name]
	entry, exists := current.Entries[name]
	f := p.TargetFactoryFile
	if phase == "cold-restored" {
		f = p.Observation.FactoryFile
	}
	if !ok || !exists || entry.Kind != "file" || entry.Device != old.Device || entry.Mode != f.Mode || entry.UID != f.Owner.UID || entry.GID != f.Owner.GID || entry.Size != int64(len(f.Data)) || entry.SHA256 != core.Hash(string(f.Data)) {
		return errors.New("交接目标基础文件身份或完整摘要不符")
	}
	projection := intrusionConfigurationTree{Entries: maps.Clone(current.Entries), Bytes: current.Bytes - entry.Size + old.Size}
	projection.Entries[name] = old
	if !reflect.DeepEqual(projection, p.Observation.Configuration) {
		return errors.New("交接仅允许固定基础文件改变，其余配置树必须保持")
	}
	return nil
}

type intrusionBackendPhaseObservation struct {
	Phase                string
	Live                 intrusionBackendPhaseLive
	Kernel               intrusionBackendPhaseKernel
	RulesetSHA256        string
	TargetImageSHA256    string
	DirectorySHA256      string
	OtherDirectorySHA256 string
}

// The producer and future reconciler share this SAME original-guard read.
// Two complete live observations surround two complete kernel observations;
// drift is refusal, never an automatic loop, retry, ticket rebuild or success.
func (s *Service) readIntrusionBackendPhase(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, phase string) (intrusionBackendPhaseObservation, error) {
	return s.readIntrusionBackendPhaseWithFactoryStage(ctx, lock, g, raw, phase, "")
}

func (s *Service) readIntrusionBackendPhaseWithFactoryStage(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, phase, stageLeaf string) (intrusionBackendPhaseObservation, error) {
	var out intrusionBackendPhaseObservation
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if !slices.Contains([]string{"staged", "covered", "retired", "persisted", "cold-before", "cold-target", "cold-restored"}, phase) || s.Config.Inspect == nil || s.Config.Run == nil {
		return out, errors.New("交接阶段缺少固定状态或完整只读执行器")
	}
	require := func() error {
		if phase == "cold-before" || phase == "cold-target" || phase == "cold-restored" {
			if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
				return err
			}
			return s.intrusionStartupRequireBefore(ctx, g)
		}
		return s.intrusionBackendGuardRequire(lock, g, raw)
	}
	if err := require(); err != nil {
		return out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	var stage *intrusionFactoryStageBinding
	if stageLeaf != "" {
		if phase != "retired" && phase != "cold-before" && phase != "cold-target" && phase != "cold-restored" {
			return out, errors.New("目标配置暂存只允许在已退役旧动作且目标完整保护的阶段核对")
		}
		if phase == "retired" {
			stage, err = s.readIntrusionFactoryForwardStage(g, raw, stageLeaf)
		} else if phase == "cold-restored" {
			stage, err = s.readIntrusionFactoryRecoveredStage(g, raw, stageLeaf)
		} else {
			stage, err = s.readIntrusionFactoryColdStage(g, raw, stageLeaf)
		}
		if err != nil {
			return out, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	before, err := s.observeIntrusionBackendPhaseWithFactoryStage(ctx, p, phase, stage)
	if err != nil {
		return out, err
	}
	timing, _ := json.Marshal(before.Timing)
	rows, err := intrusionLiveBansDecode(timing, p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart)
	if err != nil {
		return out, err
	}
	ips := make([]netip.Addr, 0, len(rows))
	for _, row := range rows {
		ips = append(ips, row.Address)
	}
	read := func(program string, args ...string) ([]byte, error) {
		bounded, done := context.WithTimeout(ctx, 8*time.Second)
		defer done()
		text, e := s.Config.Inspect(bounded, program, args...)
		if e != nil || bounded.Err() != nil {
			return nil, errors.New("交接内核只读观察未完成，未重试")
		}
		return []byte(text), nil
	}
	sample := func() (intrusionBackendPhaseObservation, error) {
		a := intrusionBackendPhaseObservation{Phase: phase}
		saves := [2][]byte{}
		for i, family := range []string{"ip", "ip6"} {
			program := []string{"/usr/sbin/iptables-save", "/usr/sbin/ip6tables-save"}[i]
			v, e := read(program, "-V")
			if e != nil {
				return a, e
			}
			if e = intrusionLegacySaveVersion(string(v), family); e != nil {
				return a, e
			}
			saves[i], e = read(program)
			if e != nil {
				return a, e
			}
		}
		full, e := read("/usr/sbin/nft", "-j", "list", "ruleset")
		if e != nil {
			return a, e
		}
		directory, e := read("/usr/sbin/nft", "-j", "list", "tables")
		if e != nil {
			return a, e
		}
		kernelPhase := phase
		if phase == "cold-before" || phase == "cold-target" || phase == "cold-restored" {
			kernelPhase = "staged"
		}
		a.Kernel, e = inspectIntrusionBackendPhaseKernel(g, saves[0], saves[1], full, directory, ips, kernelPhase)
		if e != nil {
			return a, e
		}
		if kernelPhase != phase && a.Kernel.TargetPresent {
			return a, errors.New("冷交接前目标内核表必须明确缺失，不能接管先前热变更")
		}
		other, target, present, e := intrusionBackendSplitNft(full, p.TargetPolicy.Table, false)
		if e != nil {
			return a, e
		}
		a.RulesetSHA256, e = intrusionBackendRulesetIdentity(other, p.TargetPolicy.Table, a.Kernel.OldIPv4, a.Kernel.OldIPv6)
		if e != nil {
			return a, e
		}
		if present {
			a.TargetImageSHA256, e = intrusionBackendUnownedNft(target)
			if e != nil {
				return a, e
			}
		}
		a.DirectorySHA256, e = intrusionDirectoryObservedIdentity(directory, p.TargetPolicy.Table, false)
		if e != nil {
			return a, e
		}
		otherDirectory, _, _, e := intrusionBackendSplitNft(directory, p.TargetPolicy.Table, true)
		if e != nil {
			return a, e
		}
		a.OtherDirectorySHA256, e = intrusionDirectoryIdentity(otherDirectory, p.TargetPolicy.Table)
		return a, e
	}
	first, err := sample()
	if err != nil {
		return out, err
	}
	if !slices.Contains(before.Actions.Actions, "nftables") && first.Kernel.TargetPresent {
		return out, errors.New("新内核表存在但原服务尚未登记目标动作，未接管孤立图像")
	}
	second, err := sample()
	if err != nil {
		return out, err
	}
	after, err := s.observeIntrusionBackendPhaseWithFactoryStage(ctx, p, phase, stage)
	if err != nil || !reflect.DeepEqual(before, after) {
		return out, errors.New("交接采样期间完整运行配置、动作、封禁起止或磁盘身份改变")
	}
	if first.RulesetSHA256 != second.RulesetSHA256 || first.TargetImageSHA256 != second.TargetImageSHA256 || first.DirectorySHA256 != second.DirectorySHA256 || first.OtherDirectorySHA256 != second.OtherDirectorySHA256 || first.Kernel.OldIPv4.PolicySHA256 != second.Kernel.OldIPv4.PolicySHA256 || first.Kernel.OldIPv6.PolicySHA256 != second.Kernel.OldIPv6.PolicySHA256 || first.Kernel.TargetSHA256 != second.Kernel.TargetSHA256 {
		return out, errors.New("交接两轮完整内核策略、目标图像或句柄改变")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = require(); err != nil {
		return out, err
	}
	second.Live = after
	return second, nil
}
