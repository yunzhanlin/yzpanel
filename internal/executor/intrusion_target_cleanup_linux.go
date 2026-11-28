//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

type intrusionTargetCleanupIntent struct {
	Format             int                           `json:"format"`
	ID                 string                        `json:"id"`
	Attempt            string                        `json:"attempt"`
	GuardSHA256        string                        `json:"guard_sha256"`
	Operation          string                        `json:"operation"`
	Origin             intrusionTargetOriginEvidence `json:"origin"`
	HandoffSHA256      string                        `json:"handoff_sha256"`
	CurrentPhaseSHA256 string                        `json:"current_phase_sha256"`
	NetNS              uint64                        `json:"netns"`
	Generation         uint32                        `json:"generation"`
	At                 string                        `json:"at"`
}
type intrusionTargetCleanupReceipt struct {
	Format             int    `json:"format"`
	ID                 string `json:"id"`
	Attempt            string `json:"attempt"`
	IntentSHA256       string `json:"intent_sha256"`
	State              string `json:"state"`
	Generation         uint32 `json:"generation"`
	CurrentPhaseSHA256 string `json:"current_phase_sha256"`
	At                 string `json:"at"`
}

// Lower recovery primitive. Keeps pending guard and action registration; this
// is NOT a normal API, complete rollback, action removal or product revision.
func (s *Service) cleanupIntrusionTarget(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (out intrusionTargetCleanupReceipt, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if s.Config.SystemRoot != "/" {
		return out, errors.New("原生清理只接受实际根和当前内核")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	module, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	defer module.Close()
	// Any existing/damaged/symlink intent is an unknown original result, not a
	// new operation. Never use absence of the table as permission to resubmit.
	if _, e := module.Lstat("target-cleanup.intent.json"); !errors.Is(e, os.ErrNotExist) {
		return out, errors.New("原目标清理已有意图或未知记录，只能观察，未重发")
	}
	channel, err := openIntrusionNftCAS()
	if err != nil {
		return out, err
	}
	defer channel.Close()
	generation, err := channel.generation(ctx)
	if err != nil {
		return out, err
	}
	boundary, err := s.readIntrusionBackendRecoveryBoundary(ctx, lock, g, raw)
	if err != nil {
		return out, err
	}
	defer boundary.Close()
	if boundary.Origin == nil || !boundary.Phase.Kernel.TargetPresent {
		return out, errors.New("原目标尚无完整原生归属，未执行删除")
	}
	again, err := channel.generation(ctx)
	if err != nil || again != generation {
		return out, errors.New("完整清理前检查期间内核代次改变，未执行删除")
	}
	phase, _ := json.Marshal(boundary.Phase)
	intent := intrusionTargetCleanupIntent{1, g.ID, g.Attempt, boundary.GuardSHA256, "delete-original-target-by-handle-and-generation", *boundary.Origin, boundary.ReceiptSHA256, hardeningJournalDigest(phase), channel.ns, generation, time.Now().UTC().Format(time.RFC3339Nano)}
	encoded, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		return out, err
	}
	// Durable quarantine is checked by every target native callback under SH.
	// Root still holds the original EX while publishing and throughout delete.
	if err = intrusionBackendExclusiveWrite(module, "target-cleanup.intent.json", encoded); err != nil {
		return out, err
	}
	saved, readErr := hardeningReadBackupLimit(module, "target-cleanup.intent.json", filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "target-cleanup.intent.json"), true, 8192)
	if readErr != nil || !saved.existed || saved.mode != 0600 || !bytes.Equal(saved.data, encoded) {
		return out, errors.New("原清理意图发布未完整读回")
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return out, err
	}
	named, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return out, err
	}
	visible, ve := named.Stat(".")
	named.Close()
	opened, oe := module.Stat(".")
	if ve != nil || oe != nil || !os.SameFile(visible, opened) {
		return out, errors.New("清理发布期间原命名目录改变")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	committed, err := channel.delete(ctx, generation, boundary.Origin.TableHandle)
	if err != nil {
		return out, intrusionNftCASFailure(err)
	}
	after, err := s.readIntrusionBackendPhase(ctx, lock, g, raw, "staged")
	if err != nil {
		return out, intrusionNftCASFailure(err)
	}
	if e := intrusionTargetCleanupPost(boundary.Phase, after); e != nil {
		return out, intrusionNftCASFailure(e)
	}
	final, err := channel.generation(ctx)
	if err != nil || final != committed {
		return out, intrusionNftCASFailure(errors.New("清理后核对期间内核代次改变"))
	}
	now, readErr := hardeningReadBackupLimit(module, "target-cleanup.intent.json", filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "target-cleanup.intent.json"), true, 8192)
	if readErr != nil || !hardeningBackupSame(saved, now) {
		return out, intrusionNftCASFailure(errors.New("原清理意图核对期间改变"))
	}
	phase, _ = json.Marshal(after)
	out = intrusionTargetCleanupReceipt{1, g.ID, g.Attempt, hardeningJournalDigest(encoded), "target_deleted_legacy_retained", committed, hardeningJournalDigest(phase), time.Now().UTC().Format(time.RFC3339Nano)}
	encoded, err = intrusionBackendGuardEncode(out)
	if err != nil {
		return out, err
	}
	if err = intrusionBackendExclusiveWrite(module, "target-cleanup.receipt.json", encoded); err != nil {
		return out, err
	}
	return out, nil
}

// The full directory MUST change when the one original target is removed.
// Preserve every other table handle/field, the full legacy policy and current
// runtime/config/tickets; do not normalize a foreign administrator change.
func intrusionTargetCleanupPost(before, after intrusionBackendPhaseObservation) error {
	live := reflect.DeepEqual(before.Live, after.Live)
	rules := before.RulesetSHA256 == after.RulesetSHA256
	directory := intrusionBackendDigestValid(before.OtherDirectorySHA256) && before.OtherDirectorySHA256 == after.OtherDirectorySHA256
	legacy := before.Kernel.OldUnownedSHA256 == after.Kernel.OldUnownedSHA256 && before.Kernel.OldIPv4.PolicySHA256 == after.Kernel.OldIPv4.PolicySHA256 && before.Kernel.OldIPv6.PolicySHA256 == after.Kernel.OldIPv6.PolicySHA256
	if !before.Kernel.TargetPresent || after.Kernel.TargetPresent || !live || !rules || !directory || !legacy {
		return fmt.Errorf("清理后核对拒绝：target_before=%t target_after=%t live=%t rules=%t other_directory=%t legacy=%t", before.Kernel.TargetPresent, after.Kernel.TargetPresent, live, rules, directory, legacy)
	}
	return nil
}
