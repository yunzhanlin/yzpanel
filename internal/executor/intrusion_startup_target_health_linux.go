//go:build linux

package executor

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"time"
)

// Current protection for the original loaded recipient after permanent files
// and their definition have been observed. This is deliberately not the old
// backend's SteadyHealth, an archive, a terminal, or authority to close a guard.
// A later service incarnation needs its own current-health protocol; the
// original recipient's handoff proof must never be relabelled as that process.
type intrusionStartupLoadedTargetSteadyHealth struct {
	coverage intrusionStartupTargetCoverage
	files    intrusionStartupLoadedTargetFileState
	factory  intrusionStartupTargetFactoryOriginals
}

type intrusionStartupLoadedTargetHealthSample struct {
	View     intrusionStartupLoadedTargetView
	Coverage intrusionStartupTargetCoverage
}

func qualifyIntrusionStartupLoadedTargetHealthSample(g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger,
	records intrusionStartupTargetConsumptionRecords, sample intrusionStartupLoadedTargetHealthSample,
) error {
	if g.Startup == nil || g.Startup.Format != 4 {
		return errors.New("目标永久健康只属于原格式4接收进程")
	}
	if _, err := qualifyIntrusionStartupTargetConsumptionRecords(g, guard, ledger, records); err != nil {
		return err
	}
	files := sample.View.Files
	if files.Position != len(intrusionStartupSteadyNames) || !files.Files.Exists ||
		!files.Load.pin.Exists || !files.Load.observed.Exists ||
		sample.View.Runtime.Kind != "steady" || sample.View.Runtime.Dirty {
		return errors.New("目标永久健康缺完整文件交换及已加载的永久定义")
	}
	if err := qualifyIntrusionStartupLoadedTargetView(files, sample.View.Runtime); err != nil {
		return err
	}
	for i, pin := range records.Pins {
		if files.Custody.Target[i] != pin {
			return errors.New("目标永久健康未绑定同一原决定、接收和加载文件")
		}
	}
	for _, pin := range files.Custody.Native {
		if !pin.Exists || pin.Mode != 0600 || pin.Inode == 0 || !intrusionBackendDigestValid(pin.SHA256) {
			return errors.New("目标永久健康缺原完整创建、来源及目标删除确认")
		}
	}
	if err := qualifyIntrusionStartupTargetCleanupCoverage(g, guard, ledger, records, sample.Coverage); err != nil {
		return err
	}
	coverage := sample.Coverage
	if coverage.MutationAuthorized || coverage.PID != strconv.FormatUint(uint64(ledger.Claim.PID), 10) ||
		coverage.Start != strconv.FormatUint(ledger.Claim.Start, 10) || !intrusionBackendDigestValid(coverage.FactorySHA256) {
		return errors.New("目标永久健康不能冒充后继进程或变更授权")
	}
	return nil
}

// The fixed production reader brackets full original loaded-target ticket,
// file, runtime, native absence and policy checks, including the existing
// bounded receipt GET. It cannot issue an action, write or retry and keeps
// one 30-second context for both complete samples.
func observeIntrusionStartupLoadedTargetSteadyHealth(ctx context.Context, g intrusionBackendGuard, guard []byte,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
	read func(context.Context) (intrusionStartupLoadedTargetHealthSample, error),
) (out intrusionStartupLoadedTargetSteadyHealth, err error) {
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if read == nil || g.Startup == nil || g.Startup.Format != 4 {
		return out, errors.New("目标永久健康缺固定完整只读通道")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	first, err := read(ctx)
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupLoadedTargetHealthSample(g, guard, ledger, records, first); err != nil {
		return out, err
	}
	second, err := read(ctx)
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupLoadedTargetHealthSample(g, guard, ledger, records, second); err != nil {
		return out, err
	}
	if !reflect.DeepEqual(first, second) {
		return out, errors.New("目标永久健康读取跨越原件、当前定义、精确票据或内核代次变化")
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	return intrusionStartupLoadedTargetSteadyHealth{coverage: second.Coverage, files: second.View.Files}, nil
}
