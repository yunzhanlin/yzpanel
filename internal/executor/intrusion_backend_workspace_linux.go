//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
)

// Metadata only. No EX lock, original-history execution, new control, daemon
// action, directory creation or raw address/configuration disclosure in GET.
func (s *Service) inspectIntrusionBackendWorkspace(ctx context.Context, lock *os.File, out intrusionWorkspaceInspection) (bool, intrusionWorkspaceInspection, error) {
	backend, err := s.intrusionBackendPendingKind()
	if err != nil {
		return true, out, err
	}
	if !backend {
		return false, out, nil
	}
	g, guard, err := s.intrusionBackendGuardPending()
	if err != nil {
		return true, out, err
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return true, out, err
	}
	if lock == nil {
		return true, out, errors.New("后端工作区缺原共享观察锁")
	}
	row := intrusionTransactionObservation{ID: g.ID, SHA256: hardeningJournalDigest(guard), Action: "backend-migration", StartedAt: g.StartedAt, State: "backend_pending", BeforeSettings: map[string]int{}, TargetSettings: map[string]int{}, BeforePorts: append([]int{}, p.Observation.SSHPorts...), TargetPorts: append([]int{}, p.Observation.SSHPorts...), SSHObservedPorts: append([]int{}, p.Observation.SSHPorts...), Detail: "原后端迁移尚未闭合；原结果未知不等于成功，显式恢复仍须完整原记录、独立任务与当前状态核对"}
	if previous, _, e := s.intrusionBackendTerminalRead(g.ID); e == nil {
		if !bytes.Equal(previous.Guard, guard) {
			return true, out, errors.New("后端恢复原终态与当前guard冲突")
		}
		row.State = "previous_backend_recovered_pending_cleanup"
	} else if !errors.Is(e, os.ErrNotExist) {
		return true, out, e
	}
	format, formatErr := s.intrusionStartupRecoveryTerminalFormat(g.ID)
	if formatErr != nil {
		return true, out, formatErr
	}
	if format == 3 {
		published, _, e := s.intrusionFactoryOriginalContext(g.ID)
		if e != nil || !bytes.Equal(published.candidate.record.Guard, guard) || row.State != "backend_pending" {
			return true, out, errors.Join(errors.New("目标恢复原终态与当前guard或旧终态冲突"), e)
		}
		row.State = "target_backend_recovered_pending_cleanup"
		row.Detail = "目标后端已记录恢复结果，原事务尚待完整收尾；历史记录不代表当前防护健康"
		// Do not feed a format-4 target into the old iptables health reader.
		// This GET has only a shared read authority. The target's live recovery
		// preflight must qualify independently before the UI permits a mutation.
		if err = s.intrusionBackendWorkspacePendingCurrent(lock, g, guard); err != nil {
			return true, out, err
		}
		out.Pending, out.Detail = &row, row.Detail
		return true, out, nil
	}
	startup, _, startupErr := s.intrusionStartupTerminalRead(g.ID)
	if startupErr == nil {
		if !bytes.Equal(startup.Guard, guard) || row.State != "backend_pending" {
			return true, out, errors.New("启动恢复终态与原guard或后端终态冲突")
		}
		row.State = "previous_backend_recovered_pending_cleanup"
	} else if !errors.Is(startupErr, os.ErrNotExist) {
		return true, out, startupErr
	}
	preflight := func() error {
		if s.Config.Inspect == nil {
			return errors.New("后端工作区缺独立只读命令入口")
		}
		// Some historical observation helpers also serve mutation protocols and
		// use Config.Run. This GET binds those helpers to the existing read-only
		// command allowlist, without copying locks or creating a new manager.
		reader := &Service{Config: s.Config}
		reader.Config.Run = s.Config.Inspect
		reader.Config.RunInput = nil
		_, prepared, e := s.intrusionBackendPlanRead(g.ID)
		if e != nil || !bytes.Equal(prepared, g.Preparation) {
			return errors.New("原后端准备记录不匹配")
		}
		boot, e := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
		if e != nil || string(boot) != p.BootID+"\n" {
			return errors.New("后端原启动身份已改变，须核对完整原恢复记录")
		}
		if g.Startup != nil && g.Startup.Format == 3 && g.Protection != nil {
			checked, err := reader.checkIntrusionStartupReplacementArchive(ctx, lock, g, guard, false, func(archive intrusionStartupArchivedReplacement) error {
				_, err := reader.observeIntrusionStartupSteadyHealth(ctx, g, archive)
				return err
			})
			if err != nil {
				return err
			}
			if checked == nil {
				return errors.New("永久启动及独立观察记录尚未齐备，请核对原任务")
			}
			if startupErr == nil && checked.pin != startup.Archive {
				return errors.New("启动恢复终态未绑定当前原归档")
			}
			return nil
		}
		if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
			return e
		}
		before, e := reader.observeIntrusionBackend(ctx)
		if e != nil || !intrusionRejoinedStaticEqual(p.Observation, before) {
			return errors.New("当前旧防护完整静态状态未知或协调动作尚未释放")
		}
		manager, e := s.readIntrusionRejoinManager(ctx, before)
		if e != nil || !intrusionRejoinManagerValid(manager, before) {
			return errors.New("当前旧防护实际管理器身份未知")
		}
		one, e := reader.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if e != nil {
			return e
		}
		two, e := reader.readIntrusionBackendKernelSample(ctx, p.TargetPolicy.Table)
		if e != nil {
			return e
		}
		after, e := reader.observeIntrusionBackend(ctx)
		if e != nil || !reflect.DeepEqual(before, after) {
			return errors.New("后端工作区只读采样期间实际状态改变")
		}
		m1, o1, op1, e := intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(one), before, p.TargetPolicy.Table)
		if e != nil {
			return e
		}
		m2, o2, op2, e := intrusionRejoinCoordinatedModel(g, intrusionRejoinImageOf(two), before, p.TargetPolicy.Table)
		if e != nil || op1 != op2 || !intrusionRejoinModelSame(m1, m2) || !reflect.DeepEqual(o1, o2) {
			return errors.New("后端工作区完整原范围与内核模型未稳定核对")
		}
		return ctx.Err()
	}
	check := preflight()
	row.RecoveryPermitted = check == nil
	if check != nil {
		row.Detail = check.Error()
	} else {
		row.Detail = "原guard及当前完整状态只读预检通过；提交时仍须核对原执行fence、历史及新恢复任务，不代表迁移成功"
	}
	out.Pending, out.StateKnown = &row, false
	out.Detail = "旧后端迁移尚有原guard；不能把局部规则恢复或未知派发结果当作整体终态"
	if err = s.intrusionObservationLockCurrent(lock); err != nil {
		return true, out, err
	}
	_, after, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(after, guard) || errors.Is(ctx.Err(), context.Canceled) {
		return true, out, errors.New("后端工作区原guard在只读采样期间改变")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		row.RecoveryPermitted = false
		row.Detail = "当前保护状态核对超时，暂不可恢复。请刷新原事务后重新核对"
	}
	return true, out, nil
}

// Recognize a closed backend recovery even though the stock previous backend
// is deliberately not represented as an installed/qualified 1.1 module.
func (s *Service) intrusionBackendWorkspaceHistory() ([]intrusionTransactionObservation, int, error) {
	rows, temporary, err := s.intrusionBackendLegacyWorkspaceHistory()
	if err != nil {
		return nil, 0, err
	}
	root, err := s.intrusionJournalRoot()
	if errors.Is(err, os.ErrNotExist) {
		return rows, temporary, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, false)
	if errors.Is(err, os.ErrNotExist) {
		return rows, temporary, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return nil, 0, err
	}
	names, err := f.Readdirnames(intrusionStartupArchiveCount + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(names) > intrusionStartupArchiveCount {
		return nil, 0, errors.New("启动恢复归档库存超限")
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok {
			return nil, 0, errors.New("启动恢复归档含未知名称")
		}
		format, e := s.intrusionStartupRecoveryTerminalFormat(id)
		if e != nil {
			return nil, 0, e
		}
		if format == 3 {
			row, e := s.intrusionStartupCurrentTargetHistoryView(id)
			if e != nil {
				return nil, 0, e
			}
			rows = append(rows, row)
			continue
		}
		t, _, err := s.intrusionStartupTerminalRead(id)
		if err != nil {
			return nil, 0, err
		}
		g, err := intrusionBackendGuardDecode(t.Guard)
		if err != nil {
			return nil, 0, err
		}
		rows = append(rows, intrusionTransactionObservation{ID: id, SHA256: t.Pending.SHA256, Action: "backend-migration",
			StartedAt: g.StartedAt, FinishedAt: t.FinishedAt, State: t.State, BeforeSettings: map[string]int{}, TargetSettings: map[string]int{},
			BeforePorts: []int{}, TargetPorts: []int{}, SSHObservedPorts: []int{},
			Detail: "原永久启动恢复与旧后端的历史回执，当前防护状态须独立核对"})
	}
	return rows, temporary, nil
}

func (s *Service) intrusionBackendLegacyWorkspaceHistory() ([]intrusionTransactionObservation, int, error) {
	rows := []intrusionTransactionObservation{}
	root, err := s.intrusionBackendTerminalRoot(false)
	if errors.Is(err, os.ErrNotExist) {
		return rows, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	if err = intrusionBackendTerminalBudget(root, 0); err != nil {
		return nil, 0, err
	}
	f, err := root.Open(".")
	if err != nil {
		return nil, 0, err
	}
	entries, err := f.ReadDir(128)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}
	if len(entries) > 128 {
		return nil, 0, errors.New("后端恢复归档超过固定件数")
	}
	temporary := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".backend-terminal-") {
			temporary++
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		v, _, e := s.intrusionBackendTerminalRead(id)
		if e != nil {
			return nil, 0, e
		}
		g, _ := intrusionBackendGuardDecode(v.Guard)
		rows = append(rows, intrusionTransactionObservation{ID: id, SHA256: v.GuardSHA256, Action: "backend-migration", StartedAt: g.StartedAt, FinishedAt: v.FinishedAt, State: v.State, BeforeSettings: map[string]int{}, TargetSettings: map[string]int{}, BeforePorts: []int{}, TargetPorts: []int{}, SSHObservedPorts: []int{}, Detail: "原任务旧后端恢复的不可变回执；原迁移未知结果保留，不是当前健康或受管1.1安装资格"})
	}
	return rows, temporary, nil
}
