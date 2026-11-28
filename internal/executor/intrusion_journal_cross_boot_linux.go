//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"time"
)

// This recovery can restore files and numeric limits only. A change in SSH
// action ports needs a new native rule transaction bound to the new kernel.
func intrusionCrossBootScope(plan intrusionJournalPlan) error {
	if !slices.Equal(plan.BeforePolicy.Ports, plan.TargetPorts) {
		return errors.New("跨启动恢复涉及 SSH 防护端口变更，当前未取得新内核规则变更依据")
	}
	return nil
}

func (s *Service) intrusionCrossBootObservation(ctx context.Context, plan intrusionJournalPlan, state string) (intrusionRuntimeState, error) {
	var empty intrusionRuntimeState
	if err := intrusionCrossBootScope(plan); err != nil {
		return empty, err
	}
	files, tree, err := s.intrusionJournalObserveFilesAndTree(ctx, plan, state)
	if err != nil {
		return empty, err
	}
	// This is the strict live reader. It establishes the current kernel
	// scope with the current addresses and handles. It never consumes the
	// historical directory, rule handles, or recorded ban addresses.
	live, err := s.readIntrusionMutationRuntime(ctx)
	if err != nil {
		return empty, err
	}
	beforeRecipe, currentRecipe := plan.ActionBefore, live.Recipe
	beforeRecipe.Values = maps.Clone(beforeRecipe.Values)
	beforeRecipe.Values["banEpoch"] = currentRecipe.Values["banEpoch"]
	if !reflect.DeepEqual(plan.BeforePolicy, live.Policy) || !reflect.DeepEqual(beforeRecipe, currentRecipe) ||
		!slices.Equal(live.SSHPorts, intrusionJournalObservedSSHPorts(plan)) || live.JournalMatch != plan.JournalMatchBefore {
		return empty, errors.New("新启动的 SSH、日志或 Fail2ban 动作超出原恢复范围")
	}
	// Numeric limits may be independently mixed. Rebind only the process
	// identity and action generation for the pure before/after comparison.
	comparison := plan
	comparison.ProcessBefore, comparison.ProcessStartBefore = live.Process, live.ProcessStart
	comparison.ActionBefore = beforeRecipe
	target := state
	if target == "mixed" {
		target = "rolled_back"
	}
	scalars, err := intrusionJournalScalarPlan(comparison, live, target)
	if err != nil {
		return empty, err
	}
	if state != "mixed" && len(scalars.Changes) != 0 {
		return empty, errors.New("新启动的实际限额尚未达到原事务终态")
	}
	if state == "mixed" {
		before, err := intrusionJournalBeforeSettings(plan)
		if err != nil {
			return empty, err
		}
		if before["ban_time_minutes"] != live.Settings["ban_time_minutes"] {
			return empty, errors.New("跨启动恢复缺少原封禁期限的连续证明，暂不能变更当前封禁时长")
		}
	}
	if err = s.intrusionJournalCheckEffective(ctx, comparison, files, live); err != nil {
		return empty, err
	}
	after, afterTree, err := s.intrusionJournalObserveFilesAndTree(ctx, plan, state)
	if err != nil {
		return empty, err
	}
	for i := range files {
		if !hardeningBackupSame(files[i], after[i]) {
			return empty, errors.New("跨启动恢复预检期间原受管文件改变")
		}
	}
	if !reflect.DeepEqual(tree, afterTree) {
		return empty, errors.New("跨启动恢复预检期间原配置树改变")
	}
	return live, ctx.Err()
}

func (s *Service) intrusionCrossBootPreflight(ctx context.Context, lock *os.File, plan intrusionJournalPlan, raw []byte, state string) error {
	boot, err := s.intrusionJournalBoot()
	if err != nil {
		return err
	}
	if boot == plan.BootID {
		return s.intrusionPendingReadPreflight(ctx, lock, plan, raw, state)
	}
	if lock == nil {
		return errors.New("跨启动恢复缺少原观察锁")
	}
	if err = s.intrusionObservationLockCurrent(lock); err != nil {
		return err
	}
	if _, err = s.intrusionCrossBootObservation(ctx, plan, state); err != nil {
		return err
	}
	actual, err := s.intrusionJournalBoot()
	if err != nil || actual != boot {
		return errors.New("跨启动恢复预检期间当前启动身份改变")
	}
	_, current, err := s.intrusionJournalPending()
	if err != nil || !bytes.Equal(current, raw) {
		return errors.New("跨启动恢复预检期间原计划改变")
	}
	return s.intrusionObservationLockCurrent(lock)
}

func intrusionCrossBootSameRuntime(before, live intrusionRuntimeState) error {
	if before.Process != live.Process || before.ProcessStart != live.ProcessStart ||
		!reflect.DeepEqual(before.Recipe, live.Recipe) || before.FilterMetadata != live.FilterMetadata ||
		before.KernelState != live.KernelState || before.KernelIdentity != live.KernelIdentity {
		return errors.New("新启动的 Fail2ban 实例或内核静态范围在恢复期间改变")
	}
	return nil
}

func (s *Service) recoverIntrusionAcrossBoot(ctx context.Context, lock *os.File, plan intrusionJournalPlan, raw []byte, boot, recovery string, inventory intrusionJournalInventory) error {
	checkOriginal := func() error {
		if err := s.intrusionJournalRequirePending(lock, plan, raw); err != nil {
			return err
		}
		actual, err := s.intrusionJournalBoot()
		if err != nil || actual != boot || actual == plan.BootID {
			return errors.New("跨启动恢复的当前启动身份改变")
		}
		return ctx.Err()
	}
	if inventory.TemporaryFiles != 0 {
		return errors.New("跨启动恢复存在未闭合终态证据")
	}
	previous, exists := inventory.Records[plan.ID]
	state, observedState := "rolled_back", "mixed"
	if exists {
		state, observedState, recovery = previous.State, previous.State, previous.RecoveryJobID
		if !intrusionTerminalMatches(previous, plan, raw, state, recovery) {
			return errors.New("跨启动恢复的原终态与原计划不一致")
		}
	} else if len(inventory.Records) >= intrusionJournalRecords || inventory.Bytes > 16<<20-intrusionJournalBytes {
		return errors.New("跨启动恢复缺少持久终态容量")
	}
	if err := checkOriginal(); err != nil {
		return err
	}
	first, err := s.intrusionCrossBootObservation(ctx, plan, observedState)
	if err != nil {
		return err
	}
	observe := func(state string) (intrusionRuntimeState, error) {
		live, err := s.intrusionCrossBootObservation(ctx, plan, state)
		if err == nil {
			err = intrusionCrossBootSameRuntime(first, live)
		}
		if err == nil {
			err = checkOriginal()
		}
		return live, err
	}
	verify := func() error {
		_, err := observe(state)
		return err
	}
	if !exists {
		before, err := intrusionJournalBeforeSettings(plan)
		if err != nil {
			return err
		}
		if err = s.intrusionJournalWriteBoundFile(ctx, plan, 0, state, checkOriginal); err != nil {
			return err
		}
		for _, field := range []struct {
			key, setting string
			factor       int
		}{{"maxretry", "max_retry", 1}, {"findtime", "find_time_minutes", 60}} {
			live, err := observe("mixed")
			if err != nil {
				return err
			}
			from, to := live.Settings[field.setting], before[field.setting]
			if from == to {
				continue
			}
			change := intrusionScalarChange{Key: field.key, From: strconv.Itoa(from * field.factor), To: strconv.Itoa(to * field.factor)}
			args, err := intrusionScalarMutationArgs(live.Process, live.ProcessStart, live.Policy.Action, change)
			if err != nil {
				return err
			}
			bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
			reply, runErr := s.Config.Run(bounded, "/usr/bin/python3", args...)
			deadlineErr := bounded.Err()
			cancel()
			if runErr != nil || deadlineErr != nil {
				return errors.New("跨启动恢复的限额写入结果待核对")
			}
			if _, err = intrusionScalarMutationDecode([]byte(reply), live.Process, live.ProcessStart, live.Policy.Action, change); err != nil {
				return err
			}
		}
		for _, slot := range []int{2, 1} {
			if err = s.intrusionJournalWriteBoundFile(ctx, plan, slot, state, checkOriginal); err != nil {
				return err
			}
		}
		if err = verify(); err != nil {
			return err
		}
		if err = s.intrusionJournalPublishTerminal(ctx, plan, raw, state, recovery, checkOriginal); err != nil {
			return err
		}
	}
	return s.intrusionJournalCloseBoundTerminal(ctx, plan, raw, state, recovery, checkOriginal, verify)
}
