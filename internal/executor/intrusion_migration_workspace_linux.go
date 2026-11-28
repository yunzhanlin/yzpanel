//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"local/panel/internal/core"
)

// Launch-only evidence is surfaced before ordinary module health inspection.
// This path never creates a lock, result, claim, or replacement helper.
func (s *Service) inspectIntrusionMigrationLaunchWorkspace(ctx context.Context, out intrusionWorkspaceInspection) (bool, intrusionWorkspaceInspection, error) {
	root, err := s.intrusionMigrationWorkerRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return false, out, nil
	}
	if err != nil {
		return true, out, err
	}
	defer root.Close()
	f, err := root.Open(".")
	if err != nil {
		return true, out, err
	}
	names, err := f.Readdirnames(3*intrusionJournalRecords + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > 3*intrusionJournalRecords {
		return true, out, errors.New("迁移启动库存未知或超限")
	}
	seen := map[string]bool{}
	for _, name := range names {
		id := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".json"), ".started"), ".closed")
		if !core.ValidID(id) || name != id+".json" && name != id+".started.json" && name != id+".closed.json" {
			return true, out, errors.New("迁移启动库存存在未知或部分记录")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		intent, launch, err := s.intrusionMigrationLaunchRead(id)
		if err != nil {
			return true, out, err
		}
		if _, err = s.intrusionMigrationResultRead(id); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return true, out, err
		}
		if _, _, err = s.intrusionBackendPlanRead(id); err == nil {
			continue // The prepared backend workspace retains its full protocol.
		} else if !errors.Is(err, os.ErrNotExist) {
			return true, out, err
		}
		if out.Pending != nil {
			return true, out, errors.New("存在多个未闭合的迁移启动意图，请核对原记录")
		}
		row := intrusionTransactionObservation{ID: id, SHA256: hardeningJournalDigest(launch), Action: "backend-migration", StartedAt: intent.CreatedAt,
			State: "backend_pending", BeforeSettings: map[string]int{}, TargetSettings: map[string]int{}, BeforePorts: []int{}, TargetPorts: []int{}, SSHObservedPorts: []int{}}
		check := s.intrusionJournalRequireClosed()
		if check == nil {
			_, _, check = s.observeIntrusionMigrationStopped(ctx, id)
		}
		row.RecoveryPermitted = check == nil
		row.Detail = "原辅助进程已停止且未保存准备记录，可按原任务显式确认；原错误与启动证据将保留"
		if check != nil {
			row.Detail = check.Error()
		}
		out.Pending = &row
	}
	if out.Pending == nil {
		return false, out, nil
	}
	out.StateKnown = false
	out.Detail = "原迁移辅助进程有未闭合启动意图，请核对原任务"
	return true, out, ctx.Err()
}
