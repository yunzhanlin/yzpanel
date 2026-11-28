//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const intrusionStartupSteadyLeaf = "steady.intent.json"

var intrusionStartupSteadyNames = [2]string{"launcher", "service-dropin"}

func intrusionStartupSteadyImages() [2]hardeningJournalFile {
	return [2]hardeningJournalFile{
		{Exists: true, Mode: 0600, Owner: &fileOwner{}, Data: []byte(intrusionJournalTimeGuardScript)},
		{Exists: true, Mode: 0644, Owner: &fileOwner{}, Data: []byte("# managed by panel: original journal timestamps\n[Service]\nExecStart=\nExecStart=/usr/bin/python3.11 -I -B /" + intrusionStartupLauncher + "\n")},
	}
}

type intrusionStartupSteadyFile struct {
	Original intrusionRejoinPin `json:"original"`
	Staged   intrusionRejoinPin `json:"staged"`
}

type intrusionStartupSteadyIntent struct {
	Format                int                           `json:"format"`
	GuardSHA256           string                        `json:"guard_sha256"`
	ClaimSHA256           string                        `json:"claim_sha256"`
	CleanupSHA256         string                        `json:"cleanup_sha256"`
	OriginalRecordsSHA256 string                        `json:"original_records_sha256"`
	Files                 [2]intrusionStartupSteadyFile `json:"files"`
	TargetRecordsSHA256   string                        `json:"target_records_sha256,omitempty"`
}

// Read the acknowledged removal of this claim's temporary protection. The
// caller also needs live replacement evidence at each publication boundary.
func intrusionStartupSteadyCleanupPin(native *os.Root, p intrusionStartupProtectionModel, ledger intrusionStartupRestartLedger) (intrusionRejoinPin, error) {
	create, raw, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil {
		return intrusionRejoinPin{}, err
	}
	i, pin, err := readIntrusionStartupReplacementCleanupIntent(native, create, raw, ledger.Scope, ledger.ClaimPin.SHA256)
	if err != nil || !pin.Exists {
		return intrusionRejoinPin{}, errors.Join(errors.New("持久启动缺原接替清理意图"), err)
	}
	receipt, cp, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
	if err != nil || !cp.Exists {
		return intrusionRejoinPin{}, errors.Join(errors.New("持久启动缺原接替清理回执"), err)
	}
	_, err = decodeIntrusionStartupProtectionCleanupReceiptWindow(receipt, i.Coverage.Generation, i.At, pin.SHA256)
	return cp, err
}

type intrusionStartupSteadySlot struct {
	target, vault     *os.Root
	targetLeaf, stage string
}

func (s *intrusionStartupSteadySlot) Close() {
	s.vault.Close()
	s.target.Close()
}

func (c *intrusionStartupFileControl) steadySlot(name string) (*intrusionStartupSteadySlot, error) {
	path, _, err := intrusionStartupFileTarget(c.g, name)
	if err != nil {
		return nil, err
	}
	absolute := c.s.systemPath("/" + path)
	target, err := intrusionBackendProgramParent(filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	vault, err := c.trash(name)
	if err != nil {
		target.Close()
		return nil, err
	}
	return &intrusionStartupSteadySlot{target, vault, filepath.Base(absolute), c.trashLeaf(name) + "-steady"}, nil
}

func (s *intrusionStartupSteadySlot) pins() (a, b intrusionRejoinPin, err error) {
	_, a, err = intrusionStartupReadTarget(s.target, s.targetLeaf)
	if err != nil {
		return a, b, err
	}
	_, b, err = intrusionStartupReadTarget(s.vault, s.stage)
	return a, b, err
}

func (s *intrusionStartupSteadySlot) stageFile(image hardeningJournalFile) (intrusionRejoinPin, error) {
	var pin intrusionRejoinPin
	f, err := s.vault.OpenFile(s.stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return pin, err
	}
	n, err := f.Write(image.Data)
	if err == nil && n != len(image.Data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Chmod(os.FileMode(image.Mode))
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return pin, err
	}
	if err = hardeningJournalSync(s.vault); err != nil {
		return pin, err
	}
	_, pin, err = intrusionStartupReadTarget(s.vault, s.stage)
	if err != nil || !intrusionStartupOwnedPin(pin, image) {
		return pin, errors.Join(errors.New("持久启动暂存图像不同"), err)
	}
	return pin, nil
}

func intrusionStartupSteadyPosition(slots [2]*intrusionStartupSteadySlot, want intrusionStartupSteadyIntent) (int, error) {
	count := 0
	for i, slot := range slots {
		a, b, err := slot.pins()
		if err != nil {
			return 0, err
		}
		file := want.Files[i]
		switch {
		case a == file.Original && b == file.Staged:
		case count == i && intrusionStartupSameOwned(a, file.Staged) && intrusionStartupSameOwned(b, file.Original):
			count++
		default:
			return 0, errors.New("持久启动图像不属于原顺序或原inode")
		}
	}
	return count, nil
}

func (s *intrusionStartupSteadySlot) exchange() error {
	target, err := s.target.Open(".")
	if err != nil {
		return err
	}
	defer target.Close()
	stage, err := s.vault.Open(".")
	if err != nil {
		return err
	}
	defer stage.Close()
	return unix.Renameat2(int(stage.Fd()), s.stage, int(target.Fd()), s.targetLeaf, unix.RENAME_EXCHANGE)
}

func (c *intrusionStartupFileControl) steadyIntentBase(ledger intrusionStartupRestartLedger, cleanup intrusionRejoinPin) (out intrusionStartupSteadyIntent, err error) {
	records, _, err := c.records()
	if err != nil || records["rollback.intent.json"] != nil {
		return out, errors.Join(errors.New("持久启动缺原完整发布或已进入撤回"), err)
	}
	out = intrusionStartupSteadyIntent{
		Format: 1, GuardSHA256: hardeningJournalDigest(c.guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		CleanupSHA256: cleanup.SHA256, OriginalRecordsSHA256: intrusionStartupOriginalRecords(records),
	}
	for i, name := range intrusionStartupSteadyNames {
		var receipt intrusionStartupFileReceipt
		if decodeIntrusionV2JSON(records[name+".receipt.json"], &receipt) != nil {
			return out, errors.New("持久启动缺旧临时文件的原发布回执")
		}
		out.Files[i].Original = receipt.Inode
	}
	return out, nil
}

func readIntrusionStartupSteadyIntent(definition *os.Root, base intrusionStartupSteadyIntent) (out intrusionStartupSteadyIntent, pin intrusionRejoinPin, err error) {
	images, err := intrusionStartupSteadyImagesForIntent(base)
	if err != nil {
		return out, pin, err
	}
	raw, pin, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLeaf, 8192)
	if err != nil || !pin.Exists {
		return base, pin, err
	}
	if !intrusionStartupRestartCanonical(raw, &out) {
		return out, pin, errors.New("持久启动意图不完整")
	}
	for i, file := range out.Files {
		base.Files[i].Staged = file.Staged
		if !intrusionStartupOwnedPin(file.Staged, images[i]) || file.Staged.Device != file.Original.Device ||
			file.Staged.Inode == file.Original.Inode {
			return out, pin, errors.New("持久启动暂存文件未绑定固定图像和设备")
		}
	}
	if out != base {
		return out, pin, errors.New("持久启动意图未绑定原接收、清理和临时文件")
	}
	return out, pin, nil
}

func (c *intrusionStartupFileControl) steadyFilePosition(definition *os.Root, ledger intrusionStartupRestartLedger, cleanup intrusionRejoinPin) (int, intrusionRejoinPin, error) {
	base, err := c.steadyIntentBase(ledger, cleanup)
	if err != nil {
		return 0, intrusionRejoinPin{}, err
	}
	return c.steadyFilePositionForBase(definition, base)
}

func (c *intrusionStartupFileControl) steadyFilePositionForBase(definition *os.Root, base intrusionStartupSteadyIntent) (int, intrusionRejoinPin, error) {
	intent, pin, err := readIntrusionStartupSteadyIntent(definition, base)
	if err != nil || !pin.Exists {
		if err == nil {
			_, err = c.projectionForPublication()
		}
		return 0, pin, err
	}
	var slots [2]*intrusionStartupSteadySlot
	for i, name := range intrusionStartupSteadyNames {
		slots[i], err = c.steadySlot(name)
		if err != nil {
			return 0, pin, err
		}
		defer slots[i].Close()
	}
	position, err := intrusionStartupSteadyPosition(slots, intent)
	if err == nil {
		_, err = c.projectStartupFiles(true, &intent, position)
	}
	return position, pin, err
}

// Publish the restartable launcher before the credential-free drop-in.
// Each exchange keeps the transient inode in the original private vault.
// An existing intent resumes from the observed pair of inodes. It never
// creates fresh staged files or swaps an already exchanged pair back.
func (c *intrusionStartupFileControl) publishSteadyFiles(
	ctx context.Context, definition, native *os.Root, p intrusionStartupProtectionModel,
	ledger intrusionStartupRestartLedger, boundary func(context.Context) error,
) error {
	guardSHA := hardeningJournalDigest(c.guard)
	if c.g.Startup == nil || c.g.Startup.Format != 3 || ledger.Scope.GuardSHA != guardSHA ||
		!ledger.ClaimPin.Exists || !intrusionBackendDigestValid(ledger.ClaimPin.SHA256) ||
		!bytes.Equal(p.Guard, c.guard) || boundary == nil {
		return errors.New("持久启动缺原接替、守卫或当前恢复边界")
	}
	cleanup, err := intrusionStartupSteadyCleanupPin(native, p, ledger)
	if err != nil {
		return err
	}
	base, err := c.steadyIntentBase(ledger, cleanup)
	if err != nil {
		return err
	}
	return c.publishSteadyFilesBound(ctx, definition, native, cleanup, base, boundary, nil)
}

// Only the two fixed legacy/loaded-target protocols construct this base.
// A new-format caller must keep its original target and native custody at
// every exchange boundary; neither this primitive nor a file intent grants
// permission to skip current runtime/kernel observations.
func (c *intrusionStartupFileControl) publishSteadyFilesBound(ctx context.Context, definition, native *os.Root,
	cleanup intrusionRejoinPin, base intrusionStartupSteadyIntent, boundary func(context.Context) error, custody func() error,
) error {
	if c.g.Startup == nil || boundary == nil || !cleanup.Exists || !intrusionBackendDigestValid(cleanup.SHA256) ||
		base.GuardSHA256 != hardeningJournalDigest(c.guard) || base.CleanupSHA256 != cleanup.SHA256 ||
		!(c.g.Startup.Format == 3 && base.Format == 1 && base.TargetRecordsSHA256 == "" ||
			c.g.Startup.Format == 4 && intrusionStartupTicketProfile(c.g.Startup) == nil && base.Format == 2+c.g.Startup.TicketMetadata && intrusionBackendDigestValid(base.TargetRecordsSHA256) && custody != nil) {
		return errors.New("持久启动文件协议与原守卫格式或完整加载范围不同")
	}
	definitionInfo, err := definition.Stat(".")
	named, ne := c.root.Lstat(intrusionStartupDefinitionDirectory)
	if err != nil || ne != nil || !hardeningJournalDirectoryInfo(named) || !os.SameFile(named, definitionInfo) {
		return errors.New("持久启动原定义目录身份改变")
	}
	want, intentPin, err := readIntrusionStartupSteadyIntent(definition, base)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		if err := boundary(ctx); err != nil {
			return err
		}
		if custody != nil {
			if err := custody(); err != nil {
				return err
			}
		}
		if err := c.s.intrusionBackendGuardIdentity(c.lock, c.g, c.guard); err != nil {
			return err
		}
		_, current, err := intrusionStartupReadRestartRecord(native, intrusionStartupProtectionCleanupReceiptLeaf, 8192)
		if err != nil || current != cleanup {
			return errors.Join(errors.New("持久启动原清理回执已改变"), err)
		}
		again, _, err := c.records()
		if err != nil || again["rollback.intent.json"] != nil || intrusionStartupOriginalRecords(again) != want.OriginalRecordsSHA256 {
			return errors.Join(errors.New("持久启动原文件发布记录已改变"), err)
		}
		return ctx.Err()
	}
	images, err := intrusionStartupSteadyImagesForPlan(c.g.Startup)
	if err != nil {
		return err
	}
	var slots [2]*intrusionStartupSteadySlot
	for i, name := range intrusionStartupSteadyNames {
		slots[i], err = c.steadySlot(name)
		if err != nil {
			return err
		}
		defer slots[i].Close()
	}
	if !intentPin.Exists {
		if _, err = c.projectionForPublication(); err != nil {
			return err
		}
		if err = check(ctx); err != nil {
			return err
		}
		for i, slot := range slots {
			a, b, err := slot.pins()
			if err != nil || a != want.Files[i].Original || b.Exists {
				return errors.Join(errors.New("持久启动旧文件或暂存槽不同"), err)
			}
			want.Files[i].Staged, err = slot.stageFile(images[i])
			if err != nil {
				return err
			}
		}
		raw, err := writeIntrusionStartupRestartRecord(definition, intrusionStartupSteadyLeaf, want)
		if err != nil {
			return err
		}
		persisted, pin, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLeaf, 8192)
		if err != nil || !pin.Exists || !bytes.Equal(raw, persisted) {
			return errors.Join(errors.New("持久启动意图未完整持久化"), err)
		}
		intentPin = pin
	}
	position, err := intrusionStartupSteadyPosition(slots, want)
	if err != nil {
		return err
	}
	for i, slot := range slots {
		if i >= position {
			if err = check(ctx); err != nil {
				return err
			}
			_, again, err := intrusionStartupReadRestartRecord(definition, intrusionStartupSteadyLeaf, 8192)
			got, positionErr := intrusionStartupSteadyPosition(slots, want)
			if err != nil || again != intentPin || positionErr != nil || got != i {
				return errors.Join(errors.New("持久启动交换前原意图或文件改变"), err, positionErr)
			}
			if err = slot.exchange(); err != nil {
				return err
			}
		}
		// Sync even when recovering after exchange and before its first sync.
		if err = errors.Join(hardeningJournalSync(slot.target), hardeningJournalSync(slot.vault)); err != nil {
			return err
		}
	}
	if count, err := intrusionStartupSteadyPosition(slots, want); err != nil || count != len(slots) {
		return errors.Join(errors.New("持久启动交换后图像未闭合"), err)
	}
	return check(ctx)
}
