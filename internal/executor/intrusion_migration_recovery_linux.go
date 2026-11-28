//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"

	"local/panel/internal/core"
)

const intrusionMigrationStoppedQuery = "--property=Id,LoadState,Transient,ActiveState,SubState,MainPID,ControlPID,ExecMainPID,InvocationID,ControlGroup,Job,Restart,KillMode,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic,Result"

func validateIntrusionMigrationStopped(p map[string]string, id string, claim intrusionMigrationWorkerClaim) error {
	if len(p) != 16 || !core.ValidID(id) || claim.JobID != id || !core.ValidID(claim.InvocationID) || claim.PID < 1 {
		return errors.New("迁移停止单元或原执行声明不完整")
	}
	for _, key := range strings.Split(strings.TrimPrefix(intrusionMigrationStoppedQuery, "--property="), ",") {
		if _, exists := p[key]; !exists {
			return errors.New("迁移停止单元缺少完整属性")
		}
	}
	exact := map[string]string{"Id": intrusionMigrationWorkerUnit(id), "LoadState": "loaded", "Transient": "yes",
		"MainPID": "0", "ControlPID": "0", "ExecMainPID": strconv.Itoa(claim.PID), "InvocationID": claim.InvocationID,
		"Job": "", "Restart": "no", "KillMode": "control-group"}
	for k, value := range exact {
		if p[k] != value {
			return fmt.Errorf("迁移辅助进程停止属性不匹配: %s", k)
		}
	}
	if !(p["ActiveState"] == "failed" && p["SubState"] == "failed" || p["ActiveState"] == "inactive" && p["SubState"] == "dead") ||
		p["ControlGroup"] != "" && p["ControlGroup"] != "/system.slice/"+intrusionMigrationWorkerUnit(id) {
		return errors.New("原迁移辅助进程仍在运行或停止状态未知")
	}
	start, e1 := strconv.ParseUint(p["ExecMainStartTimestampMonotonic"], 10, 64)
	end, e2 := strconv.ParseUint(p["ExecMainExitTimestampMonotonic"], 10, 64)
	if e1 != nil || e2 != nil || start == 0 || end < start {
		return errors.New("原迁移辅助进程缺实际执行与结束时间")
	}
	switch p["Result"] {
	case "success", "exit-code", "signal", "core-dump", "timeout", "oom-kill", "resources":
	default:
		return errors.New("原迁移辅助进程结束原因未知")
	}
	return nil
}

// Only the fixed original unit is inspected. Missing/collected units, changed
// boots, a live restart interval, and an unclaimed launch are not drain proof.
func (s *Service) observeIntrusionMigrationStopped(ctx context.Context, id string) (map[string]string, []byte, error) {
	intent, launch, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		return nil, nil, err
	}
	boot, err := s.intrusionJournalBoot()
	if err != nil || boot != intent.BootID {
		return nil, nil, errors.New("迁移原启动身份改变，无法采用旧停止单元")
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	raw, pin, err := intrusionRejoinRead(root, id+".started.json", id+".started.json", 8192)
	var claim intrusionMigrationWorkerClaim
	if err != nil || !pin.Exists || pin.Mode != 0600 || decodeIntrusionV2JSON(raw, &claim) != nil ||
		claim.JobID != id || claim.IntentSHA256 != hardeningJournalDigest(launch) || !hardeningCanonicalTime(claim.At) || claim.At < intent.CreatedAt {
		return nil, nil, errors.New("迁移停止检查缺原完整执行声明")
	}
	if s.Config.Inspect == nil {
		return nil, nil, errors.New("迁移停止检查缺只读入口")
	}
	body, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", intrusionMigrationWorkerUnit(id), intrusionMigrationStoppedQuery)
	if err != nil || len(body) > 8192 || !strings.HasSuffix(body, "\n") {
		return nil, nil, errors.Join(errors.New("原迁移单元不可完整读取"), err)
	}
	props := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, exists := props[k]; !ok || exists {
			return nil, nil, errors.New("迁移停止单元属性未知或重复")
		}
		props[k] = v
	}
	if err = validateIntrusionMigrationStopped(props, id, claim); err != nil {
		return nil, nil, err
	}
	group := "/system.slice/" + intrusionMigrationWorkerUnit(id)
	// Always inspect the canonical cgroup even when systemd cleared its field.
	// populated includes forked children and descendant cgroups.
	if err = s.phpUnitGroupEmpty(group, group); err != nil {
		return nil, nil, err
	}
	return props, raw, ctx.Err()
}

// Called under the existing compatibility and EX journal locks. Recovery only
// records proof that this original claimed helper stopped before preparation.
// No stop/start/reload, native write, or replacement launch is dispatched.
func (s *Service) recoverIntrusionMigrationLaunch(ctx context.Context, id, digest, recovery string, add func(string)) (bool, error) {
	_, launch, err := s.intrusionMigrationLaunchRead(id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || digest != hardeningJournalDigest(launch) || !core.ValidID(recovery) || recovery == id {
		return true, errors.Join(errors.New("迁移准备前恢复未绑定原启动摘要及独立任务"), err)
	}
	if _, _, err = s.intrusionBackendPlanRead(id); err == nil {
		return false, nil // Existing prepared migration owns the full protocol.
	} else if !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return true, err
	}
	if result, e := s.intrusionMigrationResultRead(id); e == nil {
		if result.Format != 2 || result.RecoveryJobID != recovery {
			return true, errors.New("原迁移已由其他终态闭合，未重写恢复身份")
		}
		add("原迁移准备前恢复已有不可变回执，已只读核对")
		return true, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return true, e
	}
	inventory, err := s.intrusionJournalInventoryRead()
	if err != nil || inventory.TemporaryFiles != 0 {
		return true, errors.Join(errors.New("迁移准备前恢复存在未知事务证据"), err)
	}
	if _, exists := inventory.Records[id]; exists {
		return true, errors.New("迁移准备前恢复与已有事务冲突")
	}
	first, claim, err := s.observeIntrusionMigrationStopped(ctx, id)
	if err != nil {
		return true, err
	}
	again, claimAgain, err := s.observeIntrusionMigrationStopped(ctx, id)
	if err != nil || !reflect.DeepEqual(first, again) || string(claim) != string(claimAgain) {
		return true, errors.Join(errors.New("迁移原进程在成对停止核对期间改变"), err)
	}
	if err = ctx.Err(); err != nil {
		return true, err
	}
	result := intrusionMigrationResult{Format: 2, JobID: id, IntentSHA256: digest, ClaimSHA256: hardeningJournalDigest(claim), State: intrusionMigrationNotStarted,
		FinishedAt: core.Now(), Detail: "原辅助进程已结束且未保存准备记录，已按原任务显式核对并保留全部证据", RecoveryJobID: recovery, StoppedUnit: first}
	raw, err := json.Marshal(result)
	if err != nil {
		return true, err
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return true, err
	}
	defer root.Close()
	if err = intrusionBackendExclusiveWrite(root, id+".closed.json", append(raw, '\n')); err != nil {
		return true, err
	}
	add(result.Detail)
	return true, nil
}
