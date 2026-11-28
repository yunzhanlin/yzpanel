//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
)

// Read-only bridge for the fixed independent format-4 controller. This joins
// current loaded-target coverage to the original temporary table's raw marker
// and handle. It does not dispatch deletion or select a cleanup protocol.
func (s *Service) observeIntrusionStartupLoadedTargetCleanup(ctx context.Context, lock *os.File, c *intrusionNftCAS, record, native *os.Root,
	g intrusionBackendGuard, guard []byte, p intrusionStartupProtectionModel, ledger intrusionStartupRestartLedger,
	records intrusionStartupTargetConsumptionRecords, boundary func(context.Context) error, allowAbsent bool,
) (out intrusionStartupTargetCoverage, origin intrusionStartupProtectionOriginSnapshot, err error) {
	if boundary == nil || c == nil || g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil ||
		c.ns != g.Protection.NetNS || c.ns != ledger.Scope.NetNS || !bytes.Equal(p.Guard, guard) {
		return out, origin, errors.New("已加载目标清理观察缺原范围和固定独立恢复边界")
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := intrusionFileRootCurrent(record, record.Name()); err != nil {
			return err
		}
		if err := intrusionFileRootCurrent(native, native.Name()); err != nil {
			return err
		}
		if err := intrusionStartupProtectedNamespace(g); err != nil {
			return err
		}
		if err := s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
			return err
		}
		if err := boundary(ctx); err != nil {
			return err
		}
		fresh, err := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
		if err != nil || !reflect.DeepEqual(fresh, records) {
			return errors.Join(errors.New("目标清理观察的原决定、消费或加载记录改变"), err)
		}
		return nil
	}
	if err = check(); err != nil {
		return out, origin, err
	}
	stored, err := readIntrusionStartupProtectedModel(record, g, guard)
	if err != nil || !reflect.DeepEqual(stored, p) {
		return out, origin, errors.Join(errors.New("目标清理观察缺原完整保护模型"), err)
	}
	pins := func() (pins [2]intrusionRejoinPin, err error) {
		_, pins[0], err = intrusionRejoinRead(record, "model.json", "model.json", intrusionBackendGuardBytes)
		if err != nil {
			return pins, err
		}
		_, pins[1], err = intrusionRejoinRead(native, intrusionStartupProtectionOriginLeaf, intrusionStartupProtectionOriginLeaf, 8192)
		if err != nil || !pins[0].Exists || !pins[1].Exists || pins[0].Mode != 0600 || pins[1].Mode != 0600 ||
			pins[0].SHA256 != ledger.Scope.ModelSHA || pins[1].SHA256 != ledger.Scope.OriginSHA {
			return pins, errors.Join(errors.New("目标清理观察缺原模型文件和原创建确认"), err)
		}
		return pins, nil
	}
	before, err := pins()
	if err != nil {
		return out, origin, err
	}
	create, createRaw, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil || create.BeforeGeneration != g.Protection.BeforeGeneration {
		return out, origin, errors.Join(errors.New("目标清理原创建意图与初始代次不符"), err)
	}
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		return out, origin, err
	}
	read := func(ctx context.Context, generation uint32) (sample intrusionBackendKernelObservation, err error) {
		if generation < create.BeforeGeneration+1 {
			return sample, errors.New("目标清理观察早于原临时保护创建")
		}
		if err = check(); err != nil {
			return sample, err
		}
		origin, err = c.observeStartupProtectionOrigin(ctx, native, p, generation)
		if err != nil {
			return sample, err
		}
		if allowAbsent && origin.Table.AbsenceConfirmed {
			return s.readIntrusionBackendKernelSample(ctx, plan.TargetPolicy.Table)
		}
		matched, err := verifyIntrusionStartupProtectionOriginReceipt(native, p, createRaw, origin)
		if err != nil || !matched {
			return sample, errors.Join(errors.New("目标清理前临时表标记或原句柄未核实"), err)
		}
		sample, err = s.readIntrusionBackendLegacySaves(ctx)
		sample.NftRuleset, sample.NftTables = origin.Shape.RemainingRuleset, origin.Shape.RemainingDirectory
		return sample, err
	}
	out, err = s.observeIntrusionStartupLoadedTargetCoverage(ctx, lock, g, guard, c, ledger, read)
	if err != nil {
		return out, origin, err
	}
	if err = qualifyIntrusionStartupTargetCleanupCoverage(g, guard, ledger, records, out); err != nil {
		return out, origin, err
	}
	if err = check(); err != nil {
		return out, origin, err
	}
	after, err := pins()
	if err != nil || after != before || origin.Table.Generation != out.Generation || origin.Table.IntentSHA256 != hardeningJournalDigest(createRaw) {
		return out, origin, errors.New("目标清理观察期间原模型、来源确认或代次改变")
	}
	return out, origin, ctx.Err()
}
