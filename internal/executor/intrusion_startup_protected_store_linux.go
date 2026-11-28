//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
)

func (s *Service) intrusionStartupProtectionNeverPublished(g intrusionBackendGuard) bool {
	root, e := s.intrusionJournalRoot()
	if e != nil {
		return false
	}
	defer root.Close()
	if _, e = root.Lstat(intrusionStartupProtectionDirectory); !errors.Is(e, os.ErrNotExist) {
		return false
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return false
	}
	_, e = root.Lstat(intrusionStartupProtectionDirectory)
	return errors.Is(e, os.ErrNotExist)
}

func (s *Service) intrusionStartupProtectedDispatchRecordsAbsent() bool {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return false
	}
	defer root.Close()
	absent := func() bool {
		for _, leaf := range []string{intrusionStartupProtectionDirectory, intrusionStartupGateDirectory, intrusionStartupFileDirectory} {
			if _, e := root.Lstat(leaf); !errors.Is(e, os.ErrNotExist) {
				return false
			}
		}
		return true
	}
	return absent() && s.intrusionManifestAnchorCurrent(root) && absent()
}

func intrusionStartupProtectionOnlyChild(root *os.Root, name string) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	entries, e := f.ReadDir(2)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) != 1 || entries[0].Name() != name {
		return errors.New("受保护Startup原控制库存不唯一或含未知记录")
	}
	return nil
}

func (s *Service) intrusionStartupProtectionRoot(g intrusionBackendGuard, create bool) (out *os.Root, err error) {
	if g.Protection == nil {
		return nil, errors.New("旧守卫未声明原内核保护，未按目录接管")
	}
	if err = validateIntrusionStartupProtectionContract(g, *g.Protection); err != nil {
		return nil, err
	}
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer anchor.Close()
	base, _, err := intrusionBackendOpenPrivate(anchor, intrusionStartupProtectionDirectory, create)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	name := intrusionBackendOperationName(g)
	op, _, err := intrusionBackendOpenPrivate(base, name, create)
	if err != nil {
		return nil, err
	}
	defer op.Close()
	if err = intrusionStartupProtectionOnlyChild(base, name); err != nil {
		return nil, err
	}
	out, created, err := intrusionBackendOpenPrivate(op, g.Protection.Control, create)
	if err != nil {
		return nil, err
	}
	if create && !created {
		out.Close()
		return nil, errors.New("原Startup内核保护控制已存在，仅观察未重发")
	}
	if err = intrusionStartupProtectionOnlyChild(op, g.Protection.Control); err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

func readIntrusionStartupProtectedModel(root *os.Root, g intrusionBackendGuard, guard []byte) (p intrusionStartupProtectionModel, err error) {
	f, e := root.Open(".")
	if e != nil {
		return p, e
	}
	entries, e := f.ReadDir(3)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) != 2 {
		return p, errors.New("原保护控制必须有完整model与native目录")
	}
	seen := map[string]bool{}
	for _, x := range entries {
		seen[x.Name()] = true
	}
	if !seen["model.json"] || !seen["native"] {
		return p, errors.New("原保护控制含未知对象")
	}
	raw, pin, e := intrusionRejoinRead(root, "model.json", "model.json", intrusionBackendGuardBytes)
	if e != nil || !pin.Exists || decodeIntrusionV2JSON(raw, &p) != nil {
		return p, errors.New("原保护model缺失或未知，未修补")
	}
	canonical, e := intrusionBackendGuardEncode(p)
	if e != nil || !bytes.Equal(canonical, raw) || validateIntrusionStartupProtectionModel(p) != nil || g.Protection == nil || !bytes.Equal(p.Guard, guard) || p.Spec.Control != g.Protection.Control || p.Spec.NetNS != g.Protection.NetNS || p.Table != g.Protection.Table {
		return p, errors.New("原保护model未绑定预声明守卫/control/table/ns")
	}
	return p, nil
}

func (s *Service) intrusionStartupProtectedCapture(g intrusionBackendGuard, p intrusionStartupProtectionModel) error {
	anchor, e := s.intrusionJournalRoot()
	if e != nil {
		return e
	}
	defer anchor.Close()
	base, _, e := intrusionBackendOpenPrivate(anchor, intrusionStartupGateDirectory, false)
	if e != nil {
		return e
	}
	defer base.Close()
	op, _, e := intrusionBackendOpenPrivate(base, intrusionBackendOperationName(g), false)
	if e != nil {
		return e
	}
	defer op.Close()
	if e = intrusionStartupProtectionOnlyChild(op, g.Protection.Control); e != nil {
		return e
	}
	record, _, e := intrusionBackendOpenPrivate(op, g.Protection.Control, false)
	if e != nil {
		return e
	}
	defer record.Close()
	return s.validateIntrusionStartupProtectedCapture(record, record.Name(), g, p)
}

func (s *Service) validateIntrusionStartupProtectedCapture(record *os.Root, originalPath string, g intrusionBackendGuard, p intrusionStartupProtectionModel) error {
	guard, e := intrusionBackendGuardEncode(g)
	if e != nil {
		return e
	}
	if e = s.validateIntrusionStartupCaptureRecordsAt(record, originalPath, g, guard); e != nil {
		return e
	}
	raw, pin, e := intrusionRejoinRead(record, "snapshot.json", "snapshot.json", 256<<10)
	var capture intrusionStartupCapture
	if e != nil || !pin.Exists || decodeIntrusionV2JSON(raw, &capture) != nil || capture.ModuleSHA256 != p.ModuleSHA256 || !reflect.DeepEqual(capture.Frame, p.Frame) || !reflect.DeepEqual(capture.Current, p.Current) {
		return errors.New("原保护model不是该控制的原完整捕获")
	}
	return nil
}

// Real upper live-lease entry, before any systemd startup-file publication.
// It owns the one fresh Capture; an older saved capture is never replay input.
func (l *intrusionStartupLease) ProtectOriginal(ctx context.Context) (out intrusionStartupProtectionOriginSnapshot, err error) {
	if l.g.Protection == nil || l.g.Format != 2 {
		return out, errors.New("旧格式启动协调没有临时内核保护授权")
	}
	// A repeated call has no work to authorize. Reject before polling the
	// authenticated daemon again, spending its finite lease or touching native
	// state. Partial/unknown publication also cannot reopen this capture.
	if _, exists := l.expected["snapshot.json"]; exists {
		return out, errors.New("原启动捕获已保存，仅可观察原保护，未刷新租期或重发")
	}
	if err = intrusionStartupProtectedNamespace(l.g); err != nil {
		return out, err
	}
	// Capture itself checks the authenticated live frame before doing any
	// work and again before retaining it.
	capture, err := l.Capture(ctx)
	if err != nil {
		return out, err
	}
	p, err := planIntrusionStartupProtection(l.g, l.guard, capture.Current, l.spec, l.intent.ModuleSHA256, capture.Frame)
	if err != nil {
		return out, err
	}
	c, err := openIntrusionNftCAS()
	if err != nil {
		return out, err
	}
	defer c.Close()
	generation, err := c.generation(ctx)
	if err != nil || generation != l.g.Protection.BeforeGeneration {
		return out, errors.New("写保护前原完整内核代次改变")
	}
	// These two private records do not dispatch anything. Keep the original
	// deadline here; the full live check below still gates the native write.
	if err = l.requireFreshLifetime(); err != nil {
		return out, err
	}
	record, err := l.s.intrusionStartupProtectionRoot(l.g, true)
	if err != nil {
		return out, err
	}
	defer record.Close()
	model, err := intrusionBackendGuardEncode(p)
	if err != nil {
		return out, err
	}
	if err = intrusionBackendExclusiveWrite(record, "model.json", model); err != nil {
		return out, err
	}
	native, _, err := intrusionBackendOpenPrivate(record, "native", true)
	if err != nil {
		return out, err
	}
	defer native.Close()
	origin, err := prepareIntrusionStartupProtectionIntent(native, p, generation)
	if err != nil {
		return out, err
	}
	if err = l.Check(ctx); err != nil {
		return out, err
	}
	if err = intrusionStartupProtectedNamespace(l.g); err != nil {
		return out, err
	}
	created, err := c.createStartupProtectionOrigin(ctx, p, origin)
	if err != nil {
		return out, err
	}
	out, err = c.observeStartupProtectionOrigin(ctx, native, p, created)
	if err != nil {
		return out, err
	}
	if err = l.Check(ctx); err != nil {
		return out, err
	}
	if err = recordIntrusionStartupProtectionOrigin(native, p, origin, created, out); err != nil {
		return out, err
	}
	l.protectionAcknowledged = true
	return out, nil
}
