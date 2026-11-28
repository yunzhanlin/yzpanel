//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"os"
)

type intrusionStartupProtectedRecoveryBoundary struct {
	s                       *Service
	lock                    *os.File
	arm                     intrusionBackendArm
	raw                     []byte
	restoredDefinitionOwner string
	additional              func(context.Context) error
}

func (b *intrusionStartupProtectedRecoveryBoundary) Check(ctx context.Context) error {
	if err := b.checkIdentity(ctx); err != nil {
		return err
	}
	if b.additional != nil {
		if err := b.additional(ctx); err != nil {
			return err
		}
	}
	if b.restoredDefinitionOwner != "" {
		if err := b.s.intrusionStartupDefinitionIdle(ctx, b.restoredDefinitionOwner); err != nil {
			return err
		}
		view, err := b.s.readIntrusionStartupDefinitionRuntime(ctx, b.arm.Guard)
		if err != nil || view.Kind != "stock" || view.Dirty {
			return errors.New("原定义恢复后已改变，未清理临时保护")
		}
		return nil
	}
	return b.s.intrusionStartupPublicationRuntime(ctx, b.arm.Guard)
}

func (b *intrusionStartupProtectedRecoveryBoundary) checkIdentity(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := intrusionStartupProtectedNamespace(b.arm.Guard); err != nil {
		return err
	}
	if err := b.s.intrusionStartupNoBackendDispatch(b.lock, b.arm.Guard, b.raw); err != nil {
		return err
	}
	if err := b.s.requireIntrusionBackendObserverUnit(ctx, b.arm); err != nil {
		return err
	}
	root, _, err := b.s.intrusionBackendObserverRoot(b.arm.ID, b.arm.Attempt, false)
	if err != nil {
		return err
	}
	defer root.Close()
	fence, err := intrusionBackendObserverRead(root, "fence.json")
	if err != nil {
		return err
	}
	if _, err = intrusionBackendObserverRecordDecode(fence, b.arm, "fenced"); err != nil {
		return err
	}
	return nil
}

func intrusionStartupProtectionNativeEmpty(root *os.Root) bool {
	f, e := root.Open(".")
	if e != nil {
		return false
	}
	defer f.Close()
	entries, e := f.ReadDir(1)
	return (e == nil || errors.Is(e, io.EOF)) && len(entries) == 0
}

func (s *Service) recoverIntrusionStartupProtection(ctx context.Context, lock *os.File, a intrusionBackendArm, raw []byte, restoredDefinitionOwner string) error {
	return s.recoverIntrusionStartupProtectionAdmitted(ctx, lock, a, raw, restoredDefinitionOwner, nil)
}

// The format-4 before-restart controller supplies its same immutable custody
// and pinned idle-manager check at EVERY native cleanup boundary. No public
// configuration or RPC can provide this additional admission.
func (s *Service) recoverIntrusionStartupProtectionAdmitted(ctx context.Context, lock *os.File, a intrusionBackendArm, raw []byte, restoredDefinitionOwner string, additional func(context.Context) error) error {
	g := a.Guard
	if s.intrusionStartupProtectionNeverPublished(g) {
		return nil
	}
	if g.Protection == nil {
		return errors.New("旧格式观察器遇到内核保护记录，未撤文件或扩权接管")
	}
	boundary := &intrusionStartupProtectedRecoveryBoundary{s: s, lock: lock, arm: a, raw: raw, restoredDefinitionOwner: restoredDefinitionOwner, additional: additional}
	if err := boundary.Check(ctx); err != nil {
		return err
	}
	record, err := s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return err
	}
	defer record.Close()
	p, err := readIntrusionStartupProtectedModel(record, g, raw)
	if err != nil {
		return err
	}
	if err = s.intrusionStartupProtectedCapture(g, p); err != nil {
		return err
	}
	if err = s.intrusionStartupGateRetractionAdmission(ctx, g); err != nil {
		return err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return err
	}
	defer native.Close()
	c, err := openIntrusionNftCAS()
	if err != nil {
		return err
	}
	defer c.Close()
	generation, err := c.generation(ctx)
	if err != nil {
		return err
	}
	if intrusionStartupProtectionNativeEmpty(native) {
		if generation != g.Protection.BeforeGeneration {
			return errors.New("原保护意图尚未发布但内核代次改变，未据缺失推断安全")
		}
		return boundary.Check(ctx)
	}
	i, origin, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil || i.BeforeGeneration != g.Protection.BeforeGeneration {
		return errors.New("原保护创建意图未绑定初始内核代次")
	}
	if _, err = native.Lstat(intrusionStartupProtectionCleanupIntentLeaf); !errors.Is(err, os.ErrNotExist) {
		o, e := c.observeStartupProtectionCleanup(ctx, native, p)
		if e != nil {
			return e
		}
		if !o.CurrentAbsent || !o.OriginalWindowVerified {
			return errors.New("原保护清理已有未知意图且当前未闭合，未重发")
		}
		return boundary.Check(ctx)
	}
	snapshot, err := c.observeStartupProtectionOrigin(ctx, native, p, generation)
	if err != nil {
		return err
	}
	if !snapshot.Table.Present {
		if generation != i.BeforeGeneration {
			return errors.New("原保护缺失但非初始未创建窗口，保留原记录")
		}
		if _, e := native.Lstat(intrusionStartupProtectionOriginLeaf); !errors.Is(e, os.ErrNotExist) {
			return errors.New("原确认创建回执与初始缺失冲突")
		}
		return boundary.Check(ctx)
	}
	if generation != i.BeforeGeneration+1 {
		return errors.New("原保护存在但完整内核已离开初始创建窗口")
	}
	if _, err = verifyIntrusionStartupProtectionOriginReceipt(native, p, origin, snapshot); err != nil {
		return err
	}
	_, err = c.deleteStartupProtectionOriginal(ctx, native, p, boundary)
	return err
}

// No native deletion on this admission path. Even an old files-only caller
// must positively prove that no owned temporary table can be left behind.
func (s *Service) intrusionStartupProtectionFileRetractionAdmission(ctx context.Context, g intrusionBackendGuard) error {
	if s.intrusionStartupProtectionNeverPublished(g) {
		return nil
	}
	if g.Protection == nil {
		return errors.New("旧格式文件恢复未声明原内核保护，保留未知记录")
	}
	if err := intrusionStartupProtectedNamespace(g); err != nil {
		return err
	}
	record, err := s.intrusionStartupProtectionRoot(g, false)
	if err != nil {
		return err
	}
	defer record.Close()
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		return err
	}
	p, err := readIntrusionStartupProtectedModel(record, g, raw)
	if err != nil {
		return err
	}
	if err = s.intrusionStartupProtectedCapture(g, p); err != nil {
		return err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", false)
	if err != nil {
		return err
	}
	defer native.Close()
	c, err := openIntrusionNftCAS()
	if err != nil {
		return err
	}
	defer c.Close()
	generation, err := c.generation(ctx)
	if err != nil {
		return err
	}
	if intrusionStartupProtectionNativeEmpty(native) {
		if generation == g.Protection.BeforeGeneration {
			return nil
		}
		return errors.New("未创建原保护的初始窗口已变，未撤文件")
	}
	i, origin, err := readIntrusionStartupProtectionIntent(native, p)
	if err != nil || i.BeforeGeneration != g.Protection.BeforeGeneration {
		return errors.New("原内核保护创建意图无效")
	}
	if _, e := native.Lstat(intrusionStartupProtectionCleanupIntentLeaf); !errors.Is(e, os.ErrNotExist) {
		o, e := c.observeStartupProtectionCleanup(ctx, native, p)
		if e != nil {
			return e
		}
		if o.CurrentAbsent && o.OriginalWindowVerified {
			return nil
		}
		return errors.New("原内核保护仍存在或未知，禁止只撤回文件")
	}
	proof, _, err := c.readStartupProtectionTable(ctx, p, origin, generation)
	if err != nil {
		return err
	}
	if proof.Present || !proof.AbsenceConfirmed || generation != i.BeforeGeneration {
		return errors.New("原临时保护尚未清理，禁止只撤回文件")
	}
	if _, e := native.Lstat(intrusionStartupProtectionOriginLeaf); !errors.Is(e, os.ErrNotExist) {
		return errors.New("原确认回执与未创建状态冲突")
	}
	return nil
}
