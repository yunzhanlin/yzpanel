//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"reflect"
)

type intrusionStartupLoadedTargetFileState struct {
	Position int
	Files    intrusionRejoinPin
	Load     intrusionStartupSteadyLoadRecords
	Custody  intrusionStartupTargetSteadyCustody
}

type intrusionStartupLoadedTargetView struct {
	Files   intrusionStartupLoadedTargetFileState
	Runtime intrusionStartupDefinitionView
}

// Missing/partial/orphan file or load records never select a more permissive
// phase. A completed file exchange is distinct from a loaded definition.
func (c *intrusionStartupFileControl) loadedTargetSteadyFileState(definition, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
) (out intrusionStartupLoadedTargetFileState, err error) {
	if c.g.Startup == nil || c.g.Startup.Format != 4 {
		return out, errors.New("目标持久文件观察只属于原格式4")
	}
	_, files, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLeaf, 8192)
	if err != nil {
		return out, err
	}
	if files.Exists {
		base, custody, err := c.loadedTargetSteadyBase(definition, native, p, ledger, records)
		if err != nil {
			return out, err
		}
		out.Custody = custody
		out.Position, out.Files, err = c.steadyFilePositionForBase(definition, base)
		if err != nil || out.Files != files {
			return out, errors.Join(errors.New("目标持久文件交换意图在观察期间改变"), err)
		}
	} else if _, err = c.projectionForPublication(); err != nil {
		return out, err
	}
	out.Load, err = readIntrusionStartupSteadyLoad(definition, files, c.g.Startup, ledger)
	if err != nil || out.Load.pin.Exists && (!files.Exists || out.Position != len(intrusionStartupSteadyNames)) {
		return out, errors.Join(errors.New("目标持久定义加载早于原完整文件交换"), err)
	}
	return out, nil
}

func qualifyIntrusionStartupLoadedTargetView(files intrusionStartupLoadedTargetFileState, runtime intrusionStartupDefinitionView) error {
	if files.Position < 0 || files.Position > len(intrusionStartupSteadyNames) ||
		files.Position > 0 && !files.Files.Exists || files.Load.pin.Exists && files.Position != len(intrusionStartupSteadyNames) ||
		(runtime.Kind != "owned" && runtime.Kind != "steady") ||
		files.Position != len(intrusionStartupSteadyNames) && (runtime.Kind != "owned" || runtime.Dirty) ||
		runtime.Kind == "steady" && (!files.Load.pin.Exists || runtime.Dirty) ||
		files.Load.observed.Exists && runtime.Kind != "steady" {
		return errors.New("目标持久文件位置、原加载记录和当前服务定义不同")
	}
	return nil
}

// The only format-4 promotion reader first derives the phase from the fixed
// original file and ACK records; the old generic runtime entry stays closed.
func (s *Service) readIntrusionStartupLoadedTargetView(ctx context.Context, lock *os.File, g intrusionBackendGuard, guard []byte, ledger intrusionStartupRestartLedger) (out intrusionStartupLoadedTargetView, err error) {
	if err = s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
		return out, err
	}
	control, err := s.openIntrusionStartupFileControl(lock, g, guard, false)
	if err != nil {
		return out, err
	}
	defer control.Close()
	definition, _, err := intrusionBackendOpenPrivate(control.root, intrusionStartupDefinitionDirectory, false)
	if err != nil {
		return out, err
	}
	defer definition.Close()
	record, err := s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return out, err
	}
	defer record.Close()
	model, err := readIntrusionStartupProtectedModel(record, g, guard)
	if err != nil {
		return out, err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return out, err
	}
	defer native.Close()
	receipts, err := s.readIntrusionStartupTargetConsumptionRecords(g, guard, ledger)
	if err != nil {
		return out, err
	}
	out.Files, err = control.loadedTargetSteadyFileState(definition, native, model, ledger, receipts)
	if err != nil {
		return out, err
	}
	out.Runtime, err = s.readIntrusionStartupReplacementRuntimeAdmitted(ctx, g, ledger, out.Files.Position == len(intrusionStartupSteadyNames))
	if err != nil {
		return out, err
	}
	if err = qualifyIntrusionStartupLoadedTargetView(out.Files, out.Runtime); err != nil {
		return out, err
	}
	again, err := control.loadedTargetSteadyFileState(definition, native, model, ledger, receipts)
	if err != nil || !reflect.DeepEqual(again, out.Files) {
		return out, errors.Join(errors.New("目标持久文件位置在实时读取期间改变"), err)
	}
	return out, ctx.Err()
}

// Fixed caller supplies full live loaded-target coverage, including current
// native absence, at every boundary. Callbacks are package-only adapters for
// component tests; no public endpoint chooses them or arbitrary paths.
func (c *intrusionStartupFileControl) finishLoadedTargetSteady(ctx context.Context, definition, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
	inspect func(context.Context) (intrusionStartupLoadedTargetView, error), reload func(context.Context, string) error,
) error {
	if inspect == nil || reload == nil {
		return errors.New("目标持久启动缺当前完整目标观察与原管理器加载")
	}
	check := func(ctx context.Context) error {
		view, err := inspect(ctx)
		if err != nil {
			return err
		}
		return qualifyIntrusionStartupLoadedTargetView(view.Files, view.Runtime)
	}
	if err := c.publishLoadedTargetSteadyFiles(ctx, definition, native, p, ledger, records, check); err != nil {
		return err
	}
	view, err := inspect(ctx)
	if err != nil || view.Files.Position != len(intrusionStartupSteadyNames) || !view.Files.Files.Exists {
		return errors.Join(errors.New("目标永久文件尚未完成原交换"), err)
	}
	current := func(ctx context.Context) (intrusionStartupDefinitionView, error) {
		again, err := inspect(ctx)
		if err != nil {
			return intrusionStartupDefinitionView{}, err
		}
		if err = qualifyIntrusionStartupLoadedTargetView(again.Files, again.Runtime); err != nil {
			return intrusionStartupDefinitionView{}, err
		}
		if again.Files.Position != view.Files.Position || again.Files.Files != view.Files.Files || again.Files.Custody != view.Files.Custody {
			return intrusionStartupDefinitionView{}, errors.New("目标永久加载期间原交换文件或加载/清理原件改变")
		}
		return again.Runtime, nil
	}
	return loadIntrusionStartupSteadyDefinition(ctx, definition, view.Files.Files, c.g.Startup, ledger, current, reload)
}
