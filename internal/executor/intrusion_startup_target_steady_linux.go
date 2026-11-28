//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
)

type intrusionStartupTargetSteadyCustody struct {
	Native          [4]intrusionRejoinPin
	Target          [3]intrusionRejoinPin
	NativeDirectory intrusionRejoinPin
	TargetDirectory intrusionRejoinPin
}

func intrusionStartupSteadyDirectoryPin(root *os.Root, label string) (intrusionRejoinPin, error) {
	if err := intrusionFileRootCurrent(root, root.Name()); err != nil {
		return intrusionRejoinPin{}, err
	}
	info, err := root.Stat(".")
	if err != nil || !hardeningJournalDirectoryInfo(info) {
		return intrusionRejoinPin{}, errors.Join(errors.New("目标持久启动原记录目录不可信"), err)
	}
	pin, err := intrusionRejoinPinFor(label, info, nil)
	// Reads and unrelated append-only observations do not refresh custody;
	// directory inode, device, ownership and mode must still be original.
	pin.Size, pin.Modified, pin.Changed = 0, 0, 0
	return pin, err
}

// A known original delete ACK is required for permanent startup publication.
// Current absence without that ACK remains an observation, not a substitute
// receipt. The caller must independently qualify live target protection at
// each boundary; this reader has no socket, dispatch or service operation.
func readIntrusionStartupLoadedTargetSteadyCleanup(native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
) (out [4]intrusionRejoinPin, err error) {
	g, err := intrusionBackendGuardDecode(p.Guard)
	if err != nil || g.Startup == nil || g.Startup.Format != 4 || validateIntrusionStartupProtectionModel(p) != nil {
		return out, errors.New("目标持久启动缺原格式4完整保护模型")
	}
	modelRaw, err := intrusionBackendGuardEncode(p)
	if err != nil || hardeningJournalDigest(modelRaw) != ledger.Scope.ModelSHA {
		return out, errors.New("目标持久启动模型与原交接不同")
	}
	read := func() ([4]intrusionRejoinPin, error) {
		var pins [4]intrusionRejoinPin
		if err := intrusionFileRootCurrent(native, native.Name()); err != nil {
			return pins, err
		}
		if err := intrusionStartupProtectionCleanupInventory(native); err != nil {
			return pins, err
		}
		create, raw, err := readIntrusionStartupProtectionIntent(native, p)
		if err != nil {
			return pins, err
		}
		_, pins[0], err = intrusionRejoinRead(native, intrusionStartupProtectionIntentLeaf, intrusionStartupProtectionIntentLeaf, 8192)
		if err != nil || pins[0].SHA256 != hardeningJournalDigest(raw) {
			return pins, errors.Join(errors.New("目标持久启动原创建意图改变"), err)
		}
		origin, pin, err := readIntrusionStartupTargetCleanupOrigin(native, create, raw, ledger)
		pins[1] = pin
		if err != nil {
			return pins, err
		}
		intent, pin, err := readIntrusionStartupTargetCleanupIntent(native, create, raw, g, p.Guard, ledger, records)
		pins[2] = pin
		if err != nil || !pin.Exists || intent.TableHandle != origin.TableHandle || intent.TargetShapeSHA256 != origin.TargetShapeSHA256 {
			return pins, errors.Join(errors.New("目标持久启动缺原加载目标的确切清理意图"), err)
		}
		receipt, pin, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
		pins[3] = pin
		if err != nil || !pin.Exists {
			return pins, errors.Join(errors.New("目标持久启动缺原删除确认，未以当前缺失补造"), err)
		}
		if _, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(receipt, intent.Coverage.Generation, intent.At, pins[2].SHA256); err != nil {
			return pins, err
		}
		for i, a := range pins {
			if !a.Exists || a.Mode != 0600 {
				return pins, errors.New("目标持久启动原生记录权限或身份不完整")
			}
			for _, b := range pins[:i] {
				if a.Device == b.Device && a.Inode == b.Inode {
					return pins, errors.New("目标持久启动原生记录共用inode")
				}
			}
		}
		return pins, intrusionFileRootCurrent(native, native.Name())
	}
	out, err = read()
	if err != nil {
		return out, err
	}
	again, err := read()
	if err != nil || out != again {
		return out, errors.Join(errors.New("目标持久启动清理原件在读取期间改变"), err)
	}
	return out, nil
}

// Read only the fixed target child of this original definition directory.
// Full live factory/runtime/native coverage is still the caller's boundary.
func (c *intrusionStartupFileControl) loadedTargetSteadyRecords(definition *os.Root, ledger intrusionStartupRestartLedger) (out intrusionStartupTargetConsumptionRecords, directory intrusionRejoinPin, err error) {
	info, err := definition.Stat(".")
	named, ne := c.root.Lstat(intrusionStartupDefinitionDirectory)
	if err != nil || ne != nil || !hardeningJournalDirectoryInfo(named) || !os.SameFile(info, named) {
		return out, directory, errors.New("目标持久启动原定义目录改变")
	}
	root, _, err := intrusionBackendOpenPrivate(definition, intrusionStartupTargetDirectory, false)
	if err != nil {
		return out, directory, err
	}
	defer root.Close()
	directory, err = intrusionStartupSteadyDirectoryPin(root, "target/")
	if err != nil {
		return out, directory, err
	}
	if err = readIntrusionStartupTargetInventory(root); err != nil {
		return out, directory, err
	}
	for i, name := range intrusionStartupTargetRecordNames {
		out.Raw[i], out.Pins[i], err = intrusionRejoinRead(root, name, name, 32<<10)
		if err != nil {
			return out, directory, err
		}
	}
	_, err = qualifyIntrusionStartupTargetConsumptionRecords(c.g, c.guard, ledger, out)
	if err == nil {
		current, e := intrusionStartupSteadyDirectoryPin(root, "target/")
		if e != nil || current != directory {
			err = errors.Join(errors.New("目标持久启动目标目录读取期间改变"), e)
		}
	}
	return out, directory, err
}

func (c *intrusionStartupFileControl) loadedTargetSteadyBase(definition, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords,
) (base intrusionStartupSteadyIntent, custody intrusionStartupTargetSteadyCustody, err error) {
	if c.g.Startup == nil || c.g.Startup.Format != 4 || !bytes.Equal(p.Guard, c.guard) {
		return base, custody, errors.New("目标持久启动不是同一原格式4控制")
	}
	fresh, directory, err := c.loadedTargetSteadyRecords(definition, ledger)
	if err != nil || !reflect.DeepEqual(fresh, records) {
		return base, custody, errors.Join(errors.New("目标持久启动原决定、消费或加载身份不同"), err)
	}
	custody.Target = fresh.Pins
	custody.TargetDirectory = directory
	custody.NativeDirectory, err = intrusionStartupSteadyDirectoryPin(native, "native/")
	if err != nil {
		return base, custody, err
	}
	custody.Native, err = readIntrusionStartupLoadedTargetSteadyCleanup(native, p, ledger, fresh)
	if err != nil {
		return base, custody, err
	}
	currentDirectory, err := intrusionStartupSteadyDirectoryPin(native, "native/")
	if err != nil || currentDirectory != custody.NativeDirectory {
		return base, custody, errors.Join(errors.New("目标持久启动原生目录读取期间改变"), err)
	}
	base, err = c.steadyIntentBase(ledger, custody.Native[3])
	if err != nil {
		return base, custody, err
	}
	raw, err := intrusionBackendGuardEncode(custody)
	if err != nil {
		return base, custody, err
	}
	base.Format, err = intrusionStartupTargetSteadyFormat(c.g.Startup)
	if err != nil {
		return base, custody, err
	}
	base.TargetRecordsSHA256 = hardeningJournalDigest(raw)
	return base, custody, nil
}

// Source capability only until the fixed loaded-target observer supplies its
// full live coverage boundary. No HTTP/Config/CLI selects this helper.
func (c *intrusionStartupFileControl) publishLoadedTargetSteadyFiles(ctx context.Context, definition, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, records intrusionStartupTargetConsumptionRecords, boundary func(context.Context) error,
) error {
	if boundary == nil {
		return errors.New("目标持久启动缺当前完整防护边界")
	}
	base, original, err := c.loadedTargetSteadyBase(definition, native, p, ledger, records)
	if err != nil {
		return err
	}
	check := func() error {
		again, current, err := c.loadedTargetSteadyBase(definition, native, p, ledger, records)
		if err != nil || current != original || again != base {
			return errors.Join(errors.New("目标持久启动发布期间原加载或原生记录改变"), err)
		}
		return nil
	}
	return c.publishSteadyFilesBound(ctx, definition, native, original.Native[3], base, boundary, check)
}
