//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionDetachCurrentName = "target-detach.current.json"

// This is a NEW explicit observation, never the missing historical result.
// It cannot prove the old reference exchange, native cleanup or full rollback.
type intrusionTargetDetachCurrent struct {
	Format                     int    `json:"format"`
	ID                         string `json:"id"`
	Attempt                    string `json:"attempt"`
	ControlID                  string `json:"control_id"`
	GuardSHA256                string `json:"guard_sha256"`
	DecisionSHA256             string `json:"decision_sha256"`
	ModuleSHA256               string `json:"module_sha256"`
	OriginalResultState        string `json:"original_result_state"`
	OriginalResultSHA256       string `json:"original_result_sha256"`
	ResumeCount                int    `json:"resume_count"`
	ResumeControlID            string `json:"resume_control_id"`
	ResumeSHA256               string `json:"resume_sha256"`
	HistoricalCleanupConfirmed bool   `json:"historical_cleanup_confirmed"`
	HistoricalDetachConfirmed  bool   `json:"historical_detach_confirmed"`
	CurrentPhaseSHA256         string `json:"current_phase_sha256"`
	NetNS                      uint64 `json:"netns"`
	PID                        string `json:"pid"`
	Start                      string `json:"start"`
	Basis                      string `json:"basis"`
	ObservedAt                 string `json:"observed_at"`
}

func intrusionDetachCurrentDecode(raw []byte, o intrusionTargetDetachObservation, g intrusionBackendGuard) (v intrusionTargetDetachCurrent, err error) {
	bad := errors.New("原移除当前确认不完整、非规范或绑定冲突")
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil || !intrusionReceiptExactKeys(raw, "format", "id", "attempt", "control_id", "guard_sha256", "decision_sha256", "module_sha256", "original_result_state", "original_result_sha256", "resume_count", "resume_control_id", "resume_sha256", "historical_cleanup_confirmed", "historical_detach_confirmed", "current_phase_sha256", "netns", "pid", "start", "basis", "observed_at") {
		return v, bad
	}
	d := o.Decision
	if v.Format != 1 || v.ID != g.ID || v.Attempt != g.Attempt || !core.ValidID(v.ControlID) || v.ControlID == g.ID || v.ControlID == g.Attempt || v.GuardSHA256 != d.GuardSHA256 || v.DecisionSHA256 != o.DecisionSHA256 || v.ModuleSHA256 != d.ModuleSHA256 || v.OriginalResultState != o.ResultState || v.OriginalResultSHA256 != o.ResultSHA256 || o.Result != nil || (o.ResultState != "missing" && o.ResultState != "partial_unknown") || v.ResumeCount != len(o.ResumeChain) || v.ResumeControlID != "" && !core.ValidID(v.ResumeControlID) || v.HistoricalCleanupConfirmed != d.HistoricalCleanupConfirmed || v.HistoricalDetachConfirmed || !intrusionBackendDigestValid(v.CurrentPhaseSHA256) || v.NetNS != d.NetNS || v.PID != g.Kernel.CurrentTiming.PID || v.Start != g.Kernel.CurrentTiming.ProcessStart || v.Basis != "current_absence_and_legacy_coverage_not_detach_history" || !intrusionCleanupCanonicalTime(v.ObservedAt) {
		return v, bad
	}
	prior := d.At
	if len(o.ResumeChain) == 0 {
		if v.ResumeControlID != "" || v.ResumeSHA256 != "" {
			return v, bad
		}
	} else {
		last := o.ResumeChain[len(o.ResumeChain)-1]
		if v.ResumeControlID != last.Intent.ControlID || v.ResumeSHA256 != last.SHA256 {
			return v, bad
		}
		prior = last.Intent.At
	}
	for _, r := range o.ResumeChain {
		if v.ControlID == r.Intent.ControlID {
			return v, bad
		}
	}
	at, _ := time.Parse(time.RFC3339Nano, v.ObservedAt)
	start, _ := time.Parse(time.RFC3339Nano, prior)
	canonical, e := intrusionBackendGuardEncode(v)
	if at.Before(start) || e != nil || !bytes.Equal(canonical, raw) {
		return v, bad
	}
	return v, nil
}

// No named partial: sync an anonymous inode, then atomically link it exactly
// once. The procfs fd directory is pinned to THIS process and verified as
// procfs; only our still-open numeric fd is followed, never a caller path.
// This is the documented linkat alternative without CAP_DAC_READ_SEARCH.
// A failure after link is unknown to the caller: inspect the original name.
func intrusionDetachCurrentPublish(ctx context.Context, root *os.Root, raw []byte, verify func() error, step func(string) error) error {
	if len(raw) == 0 || len(raw) > 8192 {
		return errors.New("原移除当前确认超过固定容量")
	}
	dir, err := openRootPathNoLinks(root, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !hardeningJournalDirectoryInfo(info) {
		return errors.New("当前确认发布目录不安全")
	}
	entries, e := dir.ReadDir(65)
	if e != nil && !errors.Is(e, io.EOF) || len(entries) >= 64 {
		return errors.New("原动作目录没有固定当前确认发布容量")
	}
	if _, e = root.Lstat(intrusionDetachCurrentName); !errors.Is(e, os.ErrNotExist) {
		return errors.New("原当前确认已存在或未知，未覆盖")
	}
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err // No fallback to a named partial, overwrite or weaker FS.
	}
	f := os.NewFile(uintptr(fd), "anonymous-intrusion-current-confirmation")
	defer f.Close()
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return err
	}
	proc, err := unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	var a, b unix.Stat_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || unix.Fstat(fd, &a) != nil || unix.Fstatat(proc, strconv.Itoa(fd), &b, 0) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Nlink != 0 || a.Uid != 0 || a.Mode&unix.S_IFMT != unix.S_IFREG || a.Mode&07777 != 0600 || a.Size != int64(len(raw)) {
		return errors.New("匿名当前确认或本进程proc描述符身份异常")
	}
	if verify == nil {
		return errors.New("缺原任务完整发布守卫")
	}
	if err = verify(); err == nil && step != nil {
		err = step("before-link")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = unix.Linkat(proc, strconv.Itoa(fd), int(dir.Fd()), intrusionDetachCurrentName, unix.AT_SYMLINK_FOLLOW)
	}
	if err == nil {
		err = dir.Sync()
	}
	if err == nil && step != nil {
		err = step("after-link")
	}
	return err
}

// Explicitly acknowledge complete CURRENT coverage after the old exchange
// result was lost. No original/resume RPC, native action, historical result,
// pending closure or terminal is written by this operation.
func (s *Service) confirmCurrentIntrusionTargetDetachment(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte, control string) (out intrusionTargetDetachObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !core.ValidID(control) || control == g.ID || control == g.Attempt {
		return out, errors.New("当前确认需要独立明确控制身份")
	}
	current, err := s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	owned := true
	defer func() {
		if owned {
			current.Close()
		}
	}()
	if current.CurrentConfirmation != nil {
		if current.CurrentConfirmation.ControlID != control {
			return out, errors.New("原当前确认已有不同控制，只能观察原件")
		}
		owned = false
		return current, nil // Transfer EX; do not refresh the saved observation.
	}
	if current.State != "current_detached_result_unknown" || current.Result != nil || !current.Current.ContinueWithoutDelete || len(current.Current.Current.Live.Actions.Actions) != 1 {
		return out, errors.New("当前并非完整旧保护下的原结果未知且已移除状态")
	}
	phase, err := intrusionBackendGuardEncode(current.Current.Current)
	if err != nil {
		return out, err
	}
	v := intrusionTargetDetachCurrent{Format: 1, ID: g.ID, Attempt: g.Attempt, ControlID: control, GuardSHA256: current.Decision.GuardSHA256, DecisionSHA256: current.DecisionSHA256, ModuleSHA256: current.Decision.ModuleSHA256, OriginalResultState: current.ResultState, OriginalResultSHA256: current.ResultSHA256, ResumeCount: len(current.ResumeChain), HistoricalCleanupConfirmed: current.Decision.HistoricalCleanupConfirmed, HistoricalDetachConfirmed: false, CurrentPhaseSHA256: hardeningJournalDigest(phase), NetNS: intrusionTargetNetNS(), PID: g.Kernel.CurrentTiming.PID, Start: g.Kernel.CurrentTiming.ProcessStart, Basis: "current_absence_and_legacy_coverage_not_detach_history", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if current.Resume != nil {
		v.ResumeControlID, v.ResumeSHA256 = current.Resume.ControlID, current.ResumeSHA256
	}
	encoded, err := intrusionBackendGuardEncode(v)
	if err != nil {
		return out, err
	}
	if _, err = intrusionDetachCurrentDecode(encoded, current, g); err != nil {
		return out, err
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	err = intrusionDetachCurrentPublish(ctx, module, encoded, func() error {
		if e := s.intrusionBackendGuardRequire(lock, g, raw); e != nil {
			return e
		}
		return s.intrusionDetachObservationRecordsCurrent(module, g, current)
	}, nil)
	if err != nil {
		return out, err
	}
	current.Close()
	out, err = s.observeIntrusionTargetDetachment(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	if out.State != "confirmed_current_detached_by_explicit_observation" || out.CurrentConfirmation == nil || out.CurrentConfirmation.ControlID != control || out.Result != nil {
		out.Close()
		return out, errors.New("当前确认已发布但复核不确定，只能观察原件")
	}
	return out, nil
}

// Compare every old record and missing slot after full sampling and again
// immediately before publishing a current-only confirmation under the held EX.
func (s *Service) intrusionDetachObservationRecordsCurrent(module *os.Root, g intrusionBackendGuard, o intrusionTargetDetachObservation) error {
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	for leaf, old := range o.records {
		info, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if !intrusionCleanupRecordSame(old.info, info) {
			return errors.New("原移除记录内容/身份在当前确认期间改变")
		}
		var now fileBackup
		if leaf == "target-detach.result.json" || leaf == "target-cleanup.receipt.json" {
			now, e = intrusionRecoveryReadResult(module, filepath.Join(base, leaf), leaf)
		} else {
			now, e = hardeningReadBackupLimit(module, leaf, filepath.Join(base, leaf), true, 8192)
		}
		if e != nil || !hardeningBackupSame(old.backup, now) {
			return errors.New("原移除记录在当前确认期间改变")
		}
	}
	chain, e := intrusionReadDetachResumeChain(module, base, o.Decision, o.DecisionSHA256)
	if e != nil || !intrusionDetachResumeChainSame(o.resumeSnapshot, chain) {
		return errors.New("原移除控制链在当前确认期间改变")
	}
	visible, e := os.Lstat(base)
	opened, oe := module.Stat(".")
	if e != nil || oe != nil || !hardeningJournalDirectoryInfo(visible) || !os.SameFile(visible, opened) {
		return errors.New("原移除目录命名身份改变")
	}
	return nil
}
