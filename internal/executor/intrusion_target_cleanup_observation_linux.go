//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// Read-only current-state classification, with the original dispatch EX held.
// A missing/partial receipt NEVER proves a historical commit. Continuation by
// observed absence is explicit and is NOT deletion, detachment or finalization.
type intrusionTargetCleanupObservation struct {
	Intent                    intrusionTargetCleanupIntent     `json:"intent"`
	Receipt                   *intrusionTargetCleanupReceipt   `json:"receipt,omitempty"`
	IntentSHA256              string                           `json:"intent_sha256"`
	ReceiptSHA256             string                           `json:"receipt_sha256,omitempty"`
	ReceiptState              string                           `json:"receipt_state"`
	State                     string                           `json:"state"`
	HistoricalCommitConfirmed bool                             `json:"historical_commit_confirmed"`
	ContinueWithoutDelete     bool                             `json:"continue_without_delete"`
	ContinuationBasis         string                           `json:"continuation_basis"`
	Current                   intrusionBackendPhaseObservation `json:"current"`
	boundary                  intrusionBackendRecoveryBoundary
}

func (o *intrusionTargetCleanupObservation) Close() error { return o.boundary.Close() }
func intrusionCleanupCanonicalTime(value string) bool {
	t, e := time.Parse(time.RFC3339Nano, value)
	return e == nil && t.UTC().Format(time.RFC3339Nano) == value
}
func intrusionCleanupRecordSame(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, yes := b.Sys().(*syscall.Stat_t)
	return ok && yes && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && x.Ctim == y.Ctim
}
func intrusionTargetCleanupIntentDecode(raw []byte, g intrusionBackendGuard) (intrusionTargetCleanupIntent, error) {
	var v intrusionTargetCleanupIntent
	bad := func() (intrusionTargetCleanupIntent, error) {
		return v, errors.New("原清理意图不完整、身份不匹配或非规范记录")
	}
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil || !intrusionReceiptExactKeys(raw, "format", "id", "attempt", "guard_sha256", "operation", "origin", "handoff_sha256", "current_phase_sha256", "netns", "generation", "at") {
		return bad()
	}
	var fields map[string]json.RawMessage
	if decodeIntrusionV2JSON(raw, &fields) != nil || !intrusionReceiptExactKeys(fields["origin"], "CreateSHA256", "OriginSHA256", "ReadySHA256", "TableHandle") {
		return bad()
	}
	if v.Format != 1 || v.ID != g.ID || v.Attempt != g.Attempt || v.Operation != "delete-original-target-by-handle-and-generation" || !intrusionBackendDigestValid(v.GuardSHA256) || !intrusionBackendDigestValid(v.HandoffSHA256) || !intrusionBackendDigestValid(v.CurrentPhaseSHA256) || v.Generation == 0 || v.Generation == ^uint32(0) || v.NetNS == 0 || !intrusionCleanupCanonicalTime(v.At) {
		return bad()
	}
	at, _ := time.Parse(time.RFC3339Nano, v.At)
	started, _ := time.Parse(time.RFC3339Nano, g.StartedAt)
	if at.Before(started) {
		return bad()
	}
	canonical, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(raw, canonical) {
		return bad()
	}
	return v, nil
}
func intrusionTargetCleanupReceiptDecode(raw []byte, i intrusionTargetCleanupIntent, intentSHA string) (intrusionTargetCleanupReceipt, error) {
	var v intrusionTargetCleanupReceipt
	bad := func() (intrusionTargetCleanupReceipt, error) {
		return v, errors.New("原清理回执不完整、身份/代次冲突或非规范记录")
	}
	if len(raw) == 0 || len(raw) > 8192 || decodeIntrusionV2JSON(raw, &v) != nil || !intrusionReceiptExactKeys(raw, "format", "id", "attempt", "intent_sha256", "state", "generation", "current_phase_sha256", "at") {
		return bad()
	}
	if v.Format != 1 || v.ID != i.ID || v.Attempt != i.Attempt || v.IntentSHA256 != intentSHA || v.State != "target_deleted_legacy_retained" || v.Generation != i.Generation+1 || !intrusionBackendDigestValid(v.CurrentPhaseSHA256) || !intrusionCleanupCanonicalTime(v.At) {
		return bad()
	}
	at, _ := time.Parse(time.RFC3339Nano, v.At)
	start, _ := time.Parse(time.RFC3339Nano, i.At)
	if at.Before(start) {
		return bad()
	}
	canonical, e := intrusionBackendGuardEncode(v)
	if e != nil || !bytes.Equal(canonical, raw) {
		return bad()
	}
	return v, nil
}
func intrusionTargetCleanupReceiptPartial(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	if !utf8.Valid(raw) || !strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		return false
	}
	var v any
	err := json.Unmarshal(raw, &v)
	var syntax *json.SyntaxError
	return errors.As(err, &syntax) && syntax.Error() == "unexpected end of JSON input" && syntax.Offset == int64(len(raw))
}

// The shared configuration reader intentionally rejects empty files. Only
// this fixed receipt may be observed empty after a killed O_EXCL writer; it
// remains UNKNOWN, not a valid receipt or a change to configuration policy.
func intrusionCleanupReadReceipt(root *os.Root, absolute string) (fileBackup, error) {
	return intrusionRecoveryReadResult(root, absolute, "target-cleanup.receipt.json")
}

// These two fixed recovery results alone may be empty after an O_EXCL writer
// dies. An empty result stays unknown; configuration readers remain strict.
func intrusionRecoveryReadResult(root *os.Root, absolute, leaf string) (fileBackup, error) {
	if leaf != "target-cleanup.receipt.json" && leaf != "target-detach.result.json" {
		return fileBackup{}, errors.New("非固定恢复结果文件")
	}
	info, e := root.Lstat(leaf)
	if e != nil || info.Size() != 0 {
		return hardeningReadBackupLimit(root, leaf, absolute, true, 8192)
	}
	bad := func() (fileBackup, error) {
		return fileBackup{}, errors.New("原空清理回执身份或读取期间状态改变")
	}
	if !hardeningFileInfo(info, true) {
		return bad()
	}
	f, e := openRootPathNoLinks(root, leaf, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return fileBackup{}, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !hardeningFileInfo(opened, true) || !intrusionCleanupRecordSame(info, opened) {
		return bad()
	}
	data, e := io.ReadAll(io.LimitReader(f, 1))
	after, ae := f.Stat()
	named, ne := root.Lstat(leaf)
	anchor, re := root.Stat(".")
	visible, ve := os.Lstat(root.Name())
	if e != nil || ae != nil || ne != nil || re != nil || ve != nil || len(data) != 0 || !os.SameFile(anchor, visible) || !hardeningJournalDirectoryInfo(visible) || !hardeningFileInfo(after, true) || !hardeningFileInfo(named, true) || !intrusionCleanupRecordSame(info, after) || !intrusionCleanupRecordSame(info, named) {
		return bad()
	}
	owner, e := fileOwnerForInfo(info)
	if e != nil {
		return fileBackup{}, e
	}
	return fileBackup{path: absolute, data: data, existed: true, mode: 0600, owner: owner}, nil
}
func (s *Service) observeIntrusionTargetCleanup(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (out intrusionTargetCleanupObservation, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	intent, err := hardeningReadBackupLimit(module, "target-cleanup.intent.json", filepath.Join(base, "target-cleanup.intent.json"), true, 8192)
	if err != nil {
		return out, err
	}
	if !intent.existed {
		return out, os.ErrNotExist
	}
	if intent.mode != 0600 {
		return out, errors.New("原清理意图权限未知")
	}
	out.Intent, err = intrusionTargetCleanupIntentDecode(intent.data, g)
	if err != nil {
		return out, err
	}
	out.IntentSHA256 = hardeningJournalDigest(intent.data)
	receipt, err := intrusionCleanupReadReceipt(module, filepath.Join(base, "target-cleanup.receipt.json"))
	if err != nil {
		return out, err
	}
	out.ReceiptState = "missing"
	if receipt.existed {
		if receipt.mode != 0600 {
			return out, errors.New("原清理回执权限未知")
		}
		out.ReceiptSHA256 = hardeningJournalDigest(receipt.data)
		if intrusionTargetCleanupReceiptPartial(receipt.data) {
			out.ReceiptState = "partial_unknown"
		} else {
			v, e := intrusionTargetCleanupReceiptDecode(receipt.data, out.Intent, out.IntentSHA256)
			if e != nil {
				return out, e
			}
			out.Receipt = &v
			out.ReceiptState = "confirmed"
			out.HistoricalCommitConfirmed = true
		}
	}
	identities := map[string]os.FileInfo{}
	for _, leaf := range []string{"target-cleanup.intent.json", "target-cleanup.receipt.json"} {
		info, e := module.Lstat(leaf)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		identities[leaf] = info
	}
	boundary, err := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	defer func() {
		if err != nil {
			boundary.Close()
		}
	}()
	binding, err := s.readIntrusionTicketBinding(module, g, raw)
	if err != nil {
		return out, err
	}
	origin, err := s.readIntrusionTargetOriginRecords(module, g, binding, nil)
	if err != nil {
		return out, err
	}
	if out.Intent.GuardSHA256 != boundary.GuardSHA256 || out.Intent.HandoffSHA256 != boundary.ReceiptSHA256 || out.Intent.Origin != origin || out.Intent.NetNS != intrusionTargetNetNS() {
		return out, errors.New("原清理意图未绑定原完整守卫/交接/归属/网络命名空间")
	}
	out.Current = boundary.Phase
	if !out.Current.Kernel.TargetPresent {
		out.ContinueWithoutDelete = true
		if out.HistoricalCommitConfirmed {
			out.State = "confirmed_current_target_absent"
			out.ContinuationBasis = "original_receipt_and_current_legacy_coverage"
		} else {
			out.State = "unconfirmed_current_target_absent"
			out.ContinuationBasis = "current_absence_and_legacy_coverage_not_commit_history"
		}
	} else {
		out.ContinuationBasis = "none"
		if out.HistoricalCommitConfirmed {
			out.State = "receipt_conflicts_current_target_present"
		} else {
			out.State = "unconfirmed_current_target_present"
		}
	}
	for _, pair := range []struct {
		name   string
		before fileBackup
	}{{"target-cleanup.intent.json", intent}, {"target-cleanup.receipt.json", receipt}} {
		info, e := module.Lstat(pair.name)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
		if !intrusionCleanupRecordSame(identities[pair.name], info) {
			return out, errors.New("续查期间原清理记录元数据改变")
		}
		var now fileBackup
		if pair.name == "target-cleanup.receipt.json" {
			now, e = intrusionCleanupReadReceipt(module, filepath.Join(base, pair.name))
		} else {
			now, e = hardeningReadBackupLimit(module, pair.name, filepath.Join(base, pair.name), true, 8192)
		}
		if e != nil || !hardeningBackupSame(pair.before, now) {
			return out, errors.New("续查期间原清理记录或缺失状态改变")
		}
	}
	named, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	visible, ve := named.Stat(".")
	named.Close()
	opened, oe := module.Stat(".")
	if ve != nil || oe != nil || !os.SameFile(visible, opened) {
		return out, errors.New("续查原命名目录改变")
	}
	if _, err = s.readIntrusionTicketBinding(module, g, raw); err != nil {
		return out, err
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	out.boundary = boundary
	return out, nil
}
