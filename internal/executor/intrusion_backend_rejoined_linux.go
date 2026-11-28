//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// A pidfd is observed, NEVER signalled. A reused numeric PID is not the old
// process, and a still-live original process is not a restart. No wait/retry.
func (s *Service) intrusionOriginalProcessGone(pid, start string) (string, error) {
	if _, e := intrusionFail2banProcess("MainPID=" + pid + "\nActiveState=active\n"); e != nil || !intrusionProcessTicksValid(start) {
		return "", errors.New("缺原完整服务进程身份")
	}
	n, _ := strconv.Atoi(pid)
	fd, err := unix.PidfdOpen(n, 0)
	if errors.Is(err, unix.ESRCH) {
		return "not_present", nil
	}
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if _, err = unix.Poll(fds, 0); err != nil {
		return "", err
	}
	if fds[0].Revents&unix.POLLIN != 0 {
		return "exited", nil
	}
	if fds[0].Revents != 0 {
		return "", errors.New("原服务pidfd状态未知")
	}
	root, err := os.OpenRoot(s.systemPath("/proc"))
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := openRootPathNoLinks(root, pid+"/stat", unix.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := unix.Poll(fds, 0); e == nil && fds[0].Revents&unix.POLLIN != 0 {
			return "exited", nil
		}
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) == 0 || len(raw) > 4096 || strings.Count(string(raw), "\n") != 1 || !strings.HasSuffix(string(raw), "\n") || !strings.HasPrefix(string(raw), pid+" (") || strings.ContainsAny(string(raw), "\x00\r") {
		return "", errors.New("原服务proc状态不完整")
	}
	process, err := parseProcStat(n, string(raw), uint64(os.Getpagesize()))
	if err != nil || process.StartTime == 0 {
		return "", errors.New("原服务proc生命期未知")
	}
	if strconv.FormatUint(process.StartTime, 10) != start {
		return "pid_reused_not_original", nil
	}
	return "", errors.New("原服务进程仍存在，不按新服务恢复")
}

// Only these two identity labels change. Every recipe/property, runtime
// limit, filter/journal/SSH and complete disk image must still match exactly.
// Original/current timing is independently decoded and NEVER replay input.
func intrusionRejoinedStaticEqual(original, current intrusionBackendObservation) bool {
	current.Legacy.PID = original.Legacy.PID
	current.Legacy.ProcessStart = original.Legacy.ProcessStart
	return intrusionBackendStaticObservationEqual(original, current)
}

type intrusionBackendRejoinedObservation struct {
	ID                         string                            `json:"id"`
	Attempt                    string                            `json:"attempt"`
	GuardSHA256                string                            `json:"guard_sha256"`
	State                      string                            `json:"state"`
	OldIdentityState           string                            `json:"old_identity_state"`
	Original                   intrusionTargetDetachObservation  `json:"original"`
	Current                    intrusionBackendObservation       `json:"current"`
	Kernel                     intrusionBackendKernelObservation `json:"kernel"`
	CurrentKernel              intrusionBackendPhaseKernel       `json:"current_kernel"`
	ObservedAt                 string                            `json:"observed_at"`
	MutationAuthorized         bool                              `json:"mutation_authorized"`
	HistoricalDetachConfirmed  bool                              `json:"historical_detach_confirmed"`
	ServiceRestartedByObserver bool                              `json:"service_restarted_by_observer"`
	boundary                   intrusionBackendRecoveryBoundary
}

func (o *intrusionBackendRejoinedObservation) Close() error { return o.boundary.Close() }

// Read immutable ORIGINAL history without depending on the old process still
// answering RPCs. This cannot bless a new service or complete the old result.
func (s *Service) readIntrusionRejoinHistory(module *os.Root, g intrusionBackendGuard, raw []byte) (out intrusionTargetDetachObservation, err error) {
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	out.records = map[string]intrusionDetachResumeRecord{}
	values := map[string]fileBackup{}
	for _, leaf := range []string{"target-cleanup.intent.json", "target-cleanup.receipt.json", "target-detach.intent.json", "target-detach.result.json", intrusionDetachCurrentName} {
		before, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		var value fileBackup
		if leaf == "target-cleanup.receipt.json" || leaf == "target-detach.result.json" {
			value, e = intrusionRecoveryReadResult(module, filepath.Join(base, leaf), leaf)
		} else {
			value, e = hardeningReadBackupLimit(module, leaf, filepath.Join(base, leaf), true, 8192)
		}
		if e != nil {
			return out, e
		}
		after, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) || !intrusionCleanupRecordSame(before, after) {
			return out, errors.New("原重接历史读取期间inode改变")
		}
		values[leaf] = value
		out.records[leaf] = intrusionDetachResumeRecord{leaf, value, before}
	}
	d := values["target-detach.intent.json"]
	if !d.existed {
		return out, errors.New("缺原移除决定，不能据新服务补历史")
	}
	out.Decision, err = intrusionTargetDetachDecisionDecode(d.data, g)
	if err != nil {
		return out, err
	}
	out.DecisionSHA256 = hardeningJournalDigest(d.data)
	cleanup := values["target-cleanup.intent.json"]
	if !cleanup.existed || hardeningJournalDigest(cleanup.data) != out.Decision.CleanupIntentSHA256 {
		return out, errors.New("原清理意图与原移除决定冲突")
	}
	intent, err := intrusionTargetCleanupIntentDecode(cleanup.data, g)
	if err != nil || intent.GuardSHA256 != hardeningJournalDigest(raw) {
		return out, errors.New("原清理意图身份未闭合")
	}
	binding, err := s.readIntrusionTicketBinding(module, g, raw)
	if err != nil || binding.ModuleSHA256 != out.Decision.ModuleSHA256 || out.Decision.GuardSHA256 != hardeningJournalDigest(raw) {
		return out, errors.New("原移除模块与原绑定冲突")
	}
	origin, err := s.readIntrusionTargetOriginRecords(module, g, binding, nil)
	if err != nil || !reflect.DeepEqual(origin, intent.Origin) {
		return out, errors.New("原清理归属与原目标记录冲突")
	}
	receipt := values["target-cleanup.receipt.json"]
	state, digest := "missing", ""
	if receipt.existed {
		digest = hardeningJournalDigest(receipt.data)
		state = "partial_unknown"
		if !intrusionTargetCleanupReceiptPartial(receipt.data) {
			if _, err = intrusionTargetCleanupReceiptDecode(receipt.data, intent, hardeningJournalDigest(cleanup.data)); err != nil {
				return out, err
			}
			state = "confirmed"
		}
	}
	if state != out.Decision.CleanupReceiptState || digest != out.Decision.CleanupReceiptSHA256 || (state == "confirmed") != out.Decision.HistoricalCleanupConfirmed {
		return out, errors.New("新服务不能改变原清理未知历史")
	}
	chain, err := intrusionReadDetachResumeChain(module, base, out.Decision, out.DecisionSHA256)
	if err != nil {
		return out, err
	}
	out.resumeSnapshot, out.ResumeChain = chain, chain.Nodes
	var evidence *intrusionTargetDetachResumeEvidence
	if len(chain.Nodes) > 0 {
		last := chain.Nodes[len(chain.Nodes)-1]
		evidence, out.Resume, out.ResumeSHA256 = &last, &last.Intent, last.SHA256
	}
	result := values["target-detach.result.json"]
	out.ResultState = "missing"
	if result.existed {
		out.ResultSHA256 = hardeningJournalDigest(result.data)
		out.ResultState = "partial_unknown"
		if !intrusionTargetCleanupReceiptPartial(result.data) {
			v, e := intrusionTargetDetachResultDecodeWithResume(result.data, out.Decision, out.DecisionSHA256, g, evidence)
			if e != nil {
				return out, e
			}
			out.Result, out.ResultState = &v, "confirmed"
		}
	}
	if v := values[intrusionDetachCurrentName]; v.existed {
		c, e := intrusionDetachCurrentDecode(v.data, out, g)
		if e != nil {
			return out, e
		}
		out.CurrentConfirmation, out.CurrentConfirmationSHA256 = &c, hardeningJournalDigest(v.data)
	}
	out.State = "original_history_only_not_new_service_commit"
	err = s.intrusionDetachObservationRecordsCurrent(module, g, out)
	return out, err
}

// Explicit READ-ONLY new-lifetime qualification under the ORIGINAL pending
// guard/arm/fence/lease. It does not restart a service, replace the old guard,
// re-ban historical IPs, grant future mutation or close pending/terminal.
func (s *Service) observeIntrusionBackendRejoined(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (out intrusionBackendRejoinedObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, err
	}
	oldState, err := s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart)
	if err != nil {
		return out, err
	}
	b, err := s.readIntrusionBackendRecoveryRecords(ctx, lock, g, raw, func(module *os.Root, binding intrusionTicketBinding) (intrusionBackendPhaseObservation, *intrusionTargetOriginEvidence, error) {
		var e error
		out.Original, e = s.readIntrusionRejoinHistory(module, g, raw)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		out.Current, e = s.observeIntrusionBackend(ctx)
		if e != nil || !intrusionRejoinedStaticEqual(plan.Observation, out.Current) || out.Current.Legacy.PID == plan.Observation.Legacy.PID && out.Current.Legacy.ProcessStart == plan.Observation.Legacy.ProcessStart {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务身份或完整旧配置未独立核对")
		}
		currentPlan := plan // Pure comparison, NEVER stored or used to mutate.
		currentPlan.Observation = out.Current
		currentPlan, e = intrusionBackendPlanDerive(currentPlan)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		out.Kernel, e = s.sampleIntrusionBackendKernelPair(ctx, currentPlan, out.Current)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		timing, _ := json.Marshal(out.Current.Timing)
		rows, e := intrusionLiveBansDecode(timing, out.Current.Legacy.PID, out.Current.Legacy.ProcessStart)
		if e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		addresses := make([]netip.Addr, 0, len(rows))
		for _, row := range rows {
			addresses = append(addresses, row.Address)
		}
		out.CurrentKernel, e = inspectIntrusionBackendPhaseKernel(g, out.Kernel.SaveIPv4, out.Kernel.SaveIPv6, out.Kernel.NftRuleset, out.Kernel.NftTables, addresses, "staged")
		if e != nil || out.CurrentKernel.TargetPresent {
			return intrusionBackendPhaseObservation{}, nil, errors.New("新服务未保留完整旧内核或原目标仍存在")
		}
		if e = s.intrusionDetachObservationRecordsCurrent(module, g, out.Original); e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
			return intrusionBackendPhaseObservation{}, nil, e
		}
		return intrusionBackendPhaseObservation{}, nil, nil
	})
	if err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			b.Close()
		}
	}()
	d := out.Original.Decision
	if d.GuardSHA256 != b.GuardSHA256 || d.ArmSHA256 != b.ArmSHA256 || d.FenceSHA256 != b.FenceSHA256 || d.ObservationSHA256 != b.ObservationSHA256 || d.NetNS != intrusionTargetNetNS() {
		return out, errors.New("新服务观察不绑定原独立恢复记录和网络命名空间")
	}
	out.ID, out.Attempt, out.GuardSHA256, out.OldIdentityState = g.ID, g.Attempt, b.GuardSHA256, oldState
	out.State = "new_service_legacy_coverage_observed_not_recovery_commit"
	out.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	out.HistoricalDetachConfirmed = out.Original.Result != nil
	out.boundary = b
	return out, ctx.Err()
}
