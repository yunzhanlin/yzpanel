//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"local/panel/internal/core"
)

// Inspect the fixed, bounded original record before selecting its decoder.
// Unknown/partial target records must never fall through to legacy rollback.
func (s *Service) intrusionStartupRecoveryTerminalFormat(id string) (int, error) {
	if !core.ValidID(id) {
		return 0, errors.New("恢复终态任务身份无效")
	}
	r, e := s.intrusionJournalRoot()
	if errors.Is(e, os.ErrNotExist) {
		return 0, nil
	}
	if e != nil {
		return 0, e
	}
	defer r.Close()
	d, _, e := intrusionBackendOpenPrivate(r, intrusionStartupTerminals, false)
	if errors.Is(e, os.ErrNotExist) {
		return 0, nil
	}
	if e != nil {
		return 0, e
	}
	defer d.Close()
	raw, pin, e := intrusionRejoinRead(d, id+".json", id+".json", intrusionBackendArmBytes)
	if e != nil {
		return 0, e
	}
	if !pin.Exists {
		return 0, nil
	}
	var fields map[string]json.RawMessage
	var format int
	if !intrusionStartupClosureFilePin(pin) || decodeIntrusionV2JSON(raw, &fields) != nil || json.Unmarshal(fields["format"], &format) != nil || (format != 1 && format != 3) || !s.intrusionManifestAnchorCurrent(r) {
		return 0, errors.New("原恢复终态格式未知或尚未具备当前目标资格")
	}
	return format, nil
}

func (s *Service) intrusionStartupCurrentRecoveryArchive(g intrusionBackendGuard, b []byte) (a intrusionStartupProtocolTargetArchive, err error) {
	r, err := s.intrusionJournalRoot()
	if err != nil {
		return a, err
	}
	defer r.Close()
	d, _, err := intrusionBackendOpenPrivate(r, intrusionStartupArchiveDirectory, false)
	if err != nil {
		return a, err
	}
	defer d.Close()
	name := intrusionBackendOperationName(g) + ".json"
	raw, pin, err := intrusionRejoinRead(d, name, name, intrusionStartupArchiveBytes)
	if err != nil {
		return a, err
	}
	if !pin.Exists {
		return a, os.ErrNotExist
	}
	image, err := decodeIntrusionStartupTargetArchiveProtocol(raw)
	if err != nil || !bytes.Equal(image.Guard, b) || !intrusionStartupClosureFilePin(pin) || !s.intrusionManifestAnchorCurrent(r) {
		return a, errors.Join(errors.New("原目标归档与当前恢复请求不符"), err)
	}
	return intrusionStartupProtocolTargetArchive{image, pin}, nil
}

// These functions are private to this package. The normal Root entry binds
// only the real fixed readers; a request cannot supply a path or adapter.
type intrusionCurrentRecoveryOperations struct {
	archive  func(context.Context, *os.File, intrusionBackendGuard, []byte) (intrusionStartupProtocolTargetArchive, error)
	retire   func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive) (intrusionStartupRetiredTargetArchive, error)
	publish  func(context.Context, *os.File, intrusionBackendGuard, []byte, string, intrusionStartupRetiredTargetArchive) (intrusionStartupPublishedCurrentTargetTerminal, error)
	complete func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupRetiredTargetArchive, intrusionStartupPublishedCurrentTargetTerminal) error
}

func (s *Service) recoverIntrusionStartupCurrentTargetOperation(ctx context.Context, l *os.File, id, digest, recovery string, add func(string)) (bool, error) {
	return s.recoverIntrusionStartupCurrentTargetWithOperations(ctx, l, id, digest, recovery, add, intrusionCurrentRecoveryOperations{
		s.publishIntrusionStartupLoadedTargetArchive, s.retireIntrusionStartupTargetArchive,
		s.publishIntrusionStartupCurrentTargetTerminal, s.completeIntrusionStartupCurrentTargetRecovery,
	})
}

func (s *Service) recoverIntrusionStartupCurrentTargetWithOperations(ctx context.Context, l *os.File, id, digest, recovery string, add func(string), ops intrusionCurrentRecoveryOperations) (bool, error) {
	format, e := s.intrusionStartupRecoveryTerminalFormat(id)
	if e != nil {
		return true, e
	}
	if format == 1 {
		return false, nil
	}
	var p intrusionStartupPublishedCurrentTargetTerminal
	var a intrusionStartupProtocolTargetArchive
	var g intrusionBackendGuard
	var b []byte
	if format == 3 {
		p, a, e = s.intrusionFactoryOriginalContext(id)
		if e != nil {
			return true, e
		}
		g, e = intrusionStartupCurrentPublishedGuard(p)
		b = p.candidate.record.Guard
	} else {
		g, b, e = s.intrusionBackendGuardPending()
		if errors.Is(e, os.ErrNotExist) {
			return false, nil
		}
		if e != nil {
			return true, e
		}
		if g.Startup == nil || g.Startup.Format != 4 {
			return false, nil
		}
		if g.Startup.TicketMetadata != 1 {
			return true, errors.New("原目标恢复尚未具备明确票据资格")
		}
		a, e = s.intrusionStartupCurrentRecoveryArchive(g, b)
		// The old before-dispatch recovery remains separate, but only after
		// positively proving that neither target archive nor dispatch exists.
		if errors.Is(e, os.ErrNotExist) && s.intrusionStartupProtectedDispatchRecordsAbsent() {
			return false, nil
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return true, e
		}
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return true, e
	}
	if g.ID != id || hardeningJournalDigest(b) != digest || !core.ValidID(recovery) || recovery == id || recovery == g.Attempt {
		return true, errors.New("目标恢复不是同一原任务、摘要或独立恢复身份")
	}
	if e = s.intrusionJournalRequireLock(l); e != nil {
		return true, e
	}
	owner, e := intrusionStartupRecoveryOwner(ctx, g)
	if e != nil || owner != recovery {
		return true, errors.New("目标恢复缺原Root任务身份")
	}
	if _, _, e = s.intrusionBackendTerminalRead(id); !errors.Is(e, os.ErrNotExist) {
		return true, errors.Join(errors.New("目标恢复与旧后端终态冲突"), e)
	}
	if ops.archive == nil || ops.retire == nil || ops.publish == nil || ops.complete == nil {
		return true, errors.New("目标恢复缺固定操作")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var retired intrusionStartupRetiredTargetArchive
	if format == 3 {
		// Historical pins identify the original attempt. They do not grant a
		// fresh action: complete rechecks the present graph/native boundary.
		retired = intrusionStartupRetiredTargetArchive{a, p.candidate.record.Intent, p.candidate.record.Retired}
	} else {
		if !a.pin.Exists {
			a, e = ops.archive(ctx, l, g, b)
			if e != nil {
				return true, e
			}
		}
		retired, e = ops.retire(ctx, l, g, b, a)
		if e != nil {
			return true, e
		}
		p, e = ops.publish(ctx, l, g, b, recovery, retired)
		if e != nil {
			return true, e
		}
	}
	if e = ops.complete(ctx, l, g, b, retired, p); e != nil {
		return true, e
	}
	add("原目标后端恢复已闭合；原迁移结果与安装版本保留，实际关闭身份由独立回执核对")
	return true, nil
}

func (s *Service) intrusionStartupCurrentRecoveryReceipt(id string, pending []byte) (core.IntrusionJobReceipt, error) {
	return s.intrusionStartupCurrentRecoveryReceiptContext(context.Background(), id, pending)
}

func (s *Service) intrusionStartupCurrentRecoveryReceiptContext(ctx context.Context, id string, pending []byte) (core.IntrusionJobReceipt, error) {
	if e := ctx.Err(); e != nil {
		return core.IntrusionJobReceipt{}, e
	}
	var out core.IntrusionJobReceipt
	p, _, e := s.intrusionFactoryOriginalContextWithContext(ctx, id)
	if e != nil {
		return out, e
	}
	g, e := intrusionStartupCurrentPublishedGuard(p)
	if e != nil {
		return out, e
	}
	b := p.candidate.record.Guard
	if _, prepared, e := s.intrusionBackendPlanRead(id); e != nil || !bytes.Equal(prepared, g.Preparation) {
		return out, errors.Join(errors.New("目标恢复缺原准备计划"), e)
	}
	out = core.IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: "pending", PlanSHA256: hardeningJournalDigest(b)}
	if pending != nil {
		if !bytes.Equal(pending, b) {
			return core.IntrusionJobReceipt{}, errors.New("目标恢复与当前pending不同")
		}
		if _, current, e := s.intrusionBackendGuardPending(); e != nil || !bytes.Equal(current, pending) {
			return core.IntrusionJobReceipt{}, errors.New("目标pending观察期间改变")
		}
		return out, nil
	}
	if e = s.intrusionPendingAdmissionContext(ctx); e != nil {
		return core.IntrusionJobReceipt{}, e
	}
	_, records, e := s.intrusionStartupClosingImageContext(ctx, g, p)
	if e != nil || !records.ReceiptPin.Exists || records.Authorization.Format != 2 || !core.ValidID(records.Authorization.RecoveryJobID) {
		return core.IntrusionJobReceipt{}, errors.Join(errors.New("目标恢复缺实际关闭任务的完整回执"), e)
	}
	out.State, out.RecoveryJobID = intrusionStartupTargetTerminalState, records.Authorization.RecoveryJobID
	return out, nil
}
