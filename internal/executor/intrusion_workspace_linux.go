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
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionRebootObservation struct {
	Jail          string                  `json:"jail"`
	Manifest      string                  `json:"manifest"`
	ManagedPolicy string                  `json:"managed_policy"`
	Runtime       *intrusionRebootRuntime `json:"runtime"`
}

type intrusionRebootRuntime struct {
	SSHPorts    []int  `json:"ssh_ports"`
	ActionPorts []int  `json:"action_ports"`
	KernelState string `json:"kernel_state"`
}

type intrusionTransactionObservation struct {
	ID                          string                      `json:"id"`
	SHA256                      string                      `json:"sha256"`
	Action                      string                      `json:"action"`
	StartedAt                   string                      `json:"started_at"`
	FinishedAt                  string                      `json:"finished_at"`
	State                       string                      `json:"state"`
	BeforeSettings              map[string]int              `json:"before_settings"`
	TargetSettings              map[string]int              `json:"target_settings"`
	BeforePorts                 []int                       `json:"before_ports"`
	TargetPorts                 []int                       `json:"target_ports"`
	SSHObservedPorts            []int                       `json:"ssh_observed_ports"`
	DurationChangesExistingBans bool                        `json:"duration_changes_existing_bans"`
	RecoveryPermitted           bool                        `json:"recovery_permitted"`
	Detail                      string                      `json:"detail"`
	Reboot                      *intrusionRebootObservation `json:"reboot,omitempty"`
	RecoveryJobID               string                      `json:"recovery_job_id,omitempty"`
}

// A pending lifetime deliberately has no current installed/healthy object.
// File absence half-way through removal is not an accepted uninstallation.
type intrusionWorkspaceInspection struct {
	Format               int                               `json:"format"`
	CheckedAt            string                            `json:"checked_at"`
	StateKnown           bool                              `json:"state_known"`
	Current              *intrusionInspection              `json:"current"`
	Pending              *intrusionTransactionObservation  `json:"pending"`
	History              []intrusionTransactionObservation `json:"history"`
	RetainedTemporaries  int                               `json:"retained_temporaries"`
	BanDurationSemantics string                            `json:"ban_duration_semantics"`
	Detail               string                            `json:"detail"`
}

func (s *Service) intrusionObservationLockCurrent(file *os.File) error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	visible, err := root.Lstat(intrusionMutationLockName)
	if file == nil {
		if !errors.Is(err, os.ErrNotExist) {
			return errors.New("入侵防护观察期间出现锁或未知对象；未采用旧状态")
		}
		if !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("入侵防护观察根目录改变")
		}
		return nil
	}
	opened, openErr := file.Stat()
	flags, flagErr := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.New("入侵防护观察必须使用原只读描述符")
	}
	if err != nil || openErr != nil || !intrusionManifestRecordInfo(visible) || !intrusionManifestRecordInfo(opened) || visible.Mode().Perm() != 0600 || opened.Mode().Perm() != 0600 || !os.SameFile(opened, visible) || !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("入侵防护原观察锁的命名身份、权限或父级改变")
	}
	return nil
}

// Existing SH lock only: no O_CREATE, chmod, exclusive upgrade or repair.
func (s *Service) intrusionObservationLock() (*os.File, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(intrusionMutationLockName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, s.intrusionObservationLockCurrent(nil)
	}
	if err != nil {
		return nil, err
	}
	if !intrusionManifestRecordInfo(info) || info.Mode().Perm() != 0600 {
		return nil, errors.New("入侵防护观察锁不可信；未修复")
	}
	file, err := root.OpenFile(intrusionMutationLockName, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		file.Close()
		return nil, errors.New("入侵防护观察锁在打开期间改变")
	}
	if err = syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("入侵防护原变更尚在执行；只读检查未创建新任务")
	}
	if err = s.intrusionObservationLockCurrent(file); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// Separate READ authority. This never calls the writer's RequireLock (which
// would convert SH to EX), and cannot authorize a scalar/file/kernel action.
func (s *Service) intrusionObservationPlan(file *os.File, original intrusionJournalPlan, raw []byte) error {
	if file == nil {
		return errors.New("原事务观察锁缺失；未创建或修复")
	}
	if err := s.intrusionObservationLockCurrent(file); err != nil {
		return err
	}
	plan, current, err := s.intrusionJournalPending()
	if err != nil {
		return err
	}
	encoded, err := intrusionJournalEncode(original)
	if err != nil || plan.ID != original.ID || !bytes.Equal(raw, current) || !bytes.Equal(raw, encoded) {
		return errors.New("入侵防护只读观察不匹配原完整待恢复记录")
	}
	return nil
}

func (s *Service) intrusionObservationBoot() (string, error) {
	raw, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	boot := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 64 || string(raw) != boot+"\n" || !hardeningBootID.MatchString(boot) {
		return "", errors.New("入侵防护当前启动身份无法核对")
	}
	return boot, nil
}

var errIntrusionObservationRebooted = errors.New("主机已在原任务提交后重启，原恢复入口已禁用")

func (s *Service) intrusionObservationOriginal(file *os.File, original intrusionJournalPlan, raw []byte) error {
	if err := s.intrusionObservationPlan(file, original, raw); err != nil {
		return err
	}
	boot, err := s.intrusionObservationBoot()
	if err != nil {
		return err
	}
	if boot != original.BootID {
		return errIntrusionObservationRebooted
	}
	return nil
}

func (s *Service) intrusionObserveAfterReboot(ctx context.Context, lock *os.File, plan intrusionJournalPlan, raw []byte) (*intrusionRebootObservation, error) {
	if err := s.intrusionObservationPlan(lock, plan, raw); err != nil {
		return nil, err
	}
	boot, err := s.intrusionObservationBoot()
	if err != nil || boot == plan.BootID {
		return nil, errors.New("采样期间无法重新核对原任务与当前启动身份")
	}

	before, beforeErr := s.intrusionJournalCurrentFiles()
	live, liveErr := s.readIntrusionRuntime(ctx, nil)
	after, afterErr := s.intrusionJournalCurrentFiles()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = s.intrusionObservationPlan(lock, plan, raw); err != nil {
		return nil, err
	}
	currentBoot, err := s.intrusionObservationBoot()
	if err != nil || currentBoot != boot {
		return nil, errors.New("采样期间启动身份改变")
	}

	classify := func(i int) string {
		if beforeErr != nil || afterErr != nil || !hardeningBackupSame(before[i], after[i]) {
			return "unknown"
		}
		file := after[i]
		matchesBefore := hardeningBackupSame(file, plan.Files[i].Before.backup(file.path))
		matchesTarget := hardeningBackupSame(file, plan.Files[i].After.backup(file.path))
		switch {
		case matchesBefore && matchesTarget:
			return "both"
		case matchesBefore:
			return "before"
		case matchesTarget:
			return "target"
		default:
			return "different"
		}
	}
	out := &intrusionRebootObservation{Jail: classify(0), Manifest: classify(1), ManagedPolicy: classify(2)}
	if liveErr == nil {
		out.Runtime = &intrusionRebootRuntime{SSHPorts: live.SSHPorts, ActionPorts: live.Policy.Ports, KernelState: live.KernelState}
	}
	return out, nil
}

func (s *Service) intrusionPendingReadPreflight(ctx context.Context, file *os.File, plan intrusionJournalPlan, raw []byte, state string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.intrusionObservationOriginal(file, plan, raw); err != nil {
		return err
	}
	files, tree, err := s.intrusionJournalObserveFilesAndTree(ctx, plan, state)
	if err != nil {
		return err
	}
	// The plan was obtained from the private canonical original while the
	// real named SH lock is held. Mixed reads are for this observer only;
	// every mutation still requires the distinct EX/original queue gates.
	live, err := s.readIntrusionRuntime(ctx, &plan)
	if err != nil {
		return err
	}
	if state != "mixed" {
		if err = intrusionJournalRuntimeAt(plan, live, state); err != nil {
			return err
		}
	}
	if err = s.intrusionJournalCheckEffective(ctx, plan, files, live); err != nil {
		return err
	}
	after, afterTree, err := s.intrusionJournalObserveFilesAndTree(ctx, plan, state)
	if err != nil {
		return err
	}
	for i := range files {
		if !hardeningBackupSame(files[i], after[i]) {
			return errors.New("入侵防护文件在只读恢复预检期间改变")
		}
	}
	if !reflect.DeepEqual(tree, afterTree) {
		return errors.New("入侵防护配置树在只读恢复预检期间改变")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return s.intrusionObservationOriginal(file, plan, raw)
}

func intrusionTransactionView(plan intrusionJournalPlan, digest, state string) (intrusionTransactionObservation, error) {
	if err := intrusionJournalValidate(plan); err != nil {
		return intrusionTransactionObservation{}, err
	}
	before, err := intrusionJournalBeforeSettings(plan)
	if err != nil {
		return intrusionTransactionObservation{}, err
	}
	return intrusionTransactionObservation{ID: plan.ID, SHA256: digest, Action: plan.Action, StartedAt: plan.StartedAt, State: state, BeforeSettings: maps.Clone(before), TargetSettings: maps.Clone(plan.TargetSettings), BeforePorts: slices.Clone(plan.BeforePolicy.Ports), TargetPorts: slices.Clone(plan.TargetPorts), SSHObservedPorts: intrusionJournalObservedSSHPorts(plan), DurationChangesExistingBans: before["ban_time_minutes"] != plan.TargetSettings["ban_time_minutes"]}, nil
}

const intrusionWorkspaceProbeTimeout = 8 * time.Second

// Used by the versioned workspace API, not a release/acceptance receipt. Only
// bounded metadata is returned: no raw dump, action body, bans or file backup.
func (s *Service) inspectIntrusionWorkspace(ctx context.Context) (intrusionWorkspaceInspection, error) {
	out := intrusionWorkspaceInspection{Format: 1, CheckedAt: core.Now(), History: []intrusionTransactionObservation{}, BanDurationSemantics: "封禁时长策略适用于当前和后续使用默认时长的封禁；开始时间不重置，到期时间可能随配置或底层恢复改变", Detail: "状态尚未完整核对；只读检查不自动安装、恢复、重载或重启"}
	probe, cancel := context.WithTimeout(ctx, intrusionWorkspaceProbeTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	lock, err := s.intrusionObservationLock()
	if err != nil {
		return out, err
	}
	if lock != nil {
		defer lock.Close()
	}
	if handled, backend, err := s.inspectIntrusionBackendWorkspace(probe, lock, out); handled {
		return backend, err
	}
	if handled, launch, err := s.inspectIntrusionMigrationLaunchWorkspace(probe, out); handled {
		if err == nil {
			err = s.intrusionObservationLockCurrent(lock)
		}
		return launch, err
	}
	backendHistory, backendTemporary, err := s.intrusionBackendWorkspaceHistory()
	if err != nil {
		return out, err
	}
	out.History = append(out.History, backendHistory...)
	plan, raw, pendingErr := s.intrusionJournalPending()
	if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
		return out, pendingErr
	}
	var inventory intrusionJournalInventory
	if len(backendHistory) > 0 {
		inventory, err = s.intrusionJournalInventoryObserve()
	} else {
		inventory, err = s.intrusionJournalInventoryRead()
	}
	if err != nil {
		return out, err
	}
	out.RetainedTemporaries = inventory.TemporaryFiles + backendTemporary
	for _, terminal := range inventory.Records {
		row, err := intrusionTransactionView(terminal.Plan, terminal.PlanSHA256, terminal.State)
		if err != nil {
			return out, err
		}
		row.FinishedAt = terminal.FinishedAt
		row.Detail = "原任务的不可变闭合回执，不是当前健康证明"
		out.History = append(out.History, row)
	}
	sort.Slice(out.History, func(i, j int) bool {
		if out.History[i].FinishedAt == out.History[j].FinishedAt {
			return out.History[i].ID > out.History[j].ID
		}
		return out.History[i].FinishedAt > out.History[j].FinishedAt
	})
	if pendingErr == nil {
		row, err := intrusionTransactionView(plan, hardeningJournalDigest(raw), "pending")
		if err != nil {
			return out, err
		}
		state := "mixed"
		var check error
		if terminal, ok := inventory.Records[plan.ID]; ok {
			row.State = terminal.State + "_pending_cleanup"
			state = terminal.State
			if !intrusionTerminalMatches(terminal, plan, raw, terminal.State, terminal.RecoveryJobID) {
				check = errors.New("原终态与待恢复记录不一致；未许可覆盖")
			}
		}
		if check == nil && inventory.TemporaryFiles != 0 {
			check = errors.New("原事务存在未闭合终态证据，暂不可恢复")
		}
		if check == nil {
			check = s.intrusionCrossBootPreflight(probe, lock, plan, raw, state)
		}
		// A slow live probe denies recovery. The original plan metadata can
		// still be returned after the held lock and exact bytes are rechecked.
		if probe.Err() != nil || errors.Is(check, context.DeadlineExceeded) {
			check = errors.New("当前保护状态核对超时，暂不可恢复。请刷新原事务后重新核对")
		}
		row.RecoveryPermitted = check == nil
		row.Detail = "当前只读预检通过；显式恢复提交时仍须重新核对原完整记录和实际状态"
		if check != nil {
			row.Detail = check.Error()
		}
		// Cross-boot recovery preflight has its own narrowly scoped errors and
		// may also succeed. Independently determine whether this read needs a
		// reboot comparison; no error sentinel grants observation or recovery.
		if boot, bootErr := s.intrusionObservationBoot(); bootErr == nil && boot != plan.BootID {
			// The strict recovery preflight and the independent diagnostics
			// both inspect live services. Give each its own deadline under
			// the same request so a slow preflight cannot consume this read.
			rebootProbe, stopRebootProbe := context.WithTimeout(ctx, intrusionWorkspaceProbeTimeout)
			row.Reboot, err = s.intrusionObserveAfterReboot(rebootProbe, lock, plan, raw)
			stopRebootProbe()
			if err != nil {
				row.RecoveryPermitted = false
				row.Detail += "。重启后的状态采样未完成。"
			}
		}
		out.Pending = &row
		out.Detail = "原事务尚未闭合；不能把文件缺失当作未安装或把已执行步骤当作整体成功"
	} else {
		current, err := s.inspectIntrusion(probe)
		if probe.Err() != nil {
			return out, probe.Err()
		}
		if len(backendHistory) > 0 && (err != nil || !current.Installed) {
			out.Detail = "后端恢复事务已关闭；当前状态未完整核对，历史回执不代表已安装或健康"
			if err = s.intrusionObservationLockCurrent(lock); err != nil {
				return out, err
			}
			if _, _, err = s.intrusionJournalPending(); !errors.Is(err, os.ErrNotExist) {
				return out, errors.New("后端恢复历史观察期间出现新原事务")
			}
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out.Current = &current
		out.StateKnown = true
		out.Detail = current.Detail
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = s.intrusionObservationLockCurrent(lock); err != nil {
		return out, err
	}
	_, after, afterErr := s.intrusionJournalPending()
	if pendingErr == nil {
		if afterErr != nil || !bytes.Equal(raw, after) {
			return out, errors.New("原待恢复记录在工作区采样期间改变")
		}
	} else if !errors.Is(afterErr, os.ErrNotExist) {
		return out, errors.New("采样期间出现新的入侵防护事务，未发布旧状态")
	}
	return out, nil
}
