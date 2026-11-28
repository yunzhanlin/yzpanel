//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionRejoinDirectory = "intrusion-legacy-rejoin"
const intrusionRejoinControlLimit = 16

type intrusionRejoinPin struct {
	Label    string `json:"label"`
	Exists   bool   `json:"exists"`
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Mode     uint32 `json:"mode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
	Changed  int64  `json:"changed"`
	SHA256   string `json:"sha256"`
}

func intrusionRejoinPinFor(label string, info os.FileInfo, raw []byte) (intrusionRejoinPin, error) {
	v := intrusionRejoinPin{Label: label}
	if info == nil {
		return v, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != 0 || info.IsDir() && !hardeningJournalDirectoryInfo(info) || !info.IsDir() && !hardeningFileInfo(info, true) {
		return v, errors.New("恢复原记录类型/身份不安全")
	}
	v.Exists, v.Device, v.Inode, v.Mode, v.UID, v.GID = true, uint64(st.Dev), st.Ino, uint32(info.Mode()), st.Uid, st.Gid
	v.Size, v.Modified, v.Changed = info.Size(), info.ModTime().UnixNano(), st.Ctim.Nano()
	if !info.IsDir() {
		if int64(len(raw)) != info.Size() {
			return v, errors.New("恢复原记录内容与完整元数据不符")
		}
		v.SHA256 = hardeningJournalDigest(raw)
	}
	return v, nil
}

// Unlike normal configuration, a zero/partial control record is durable unknown
// evidence. Inspect it without interpreting it as a completed checkpoint and
// never truncate, repair, unlink or overwrite it.
func intrusionRejoinRead(root *os.Root, leaf, label string, limit int64) ([]byte, intrusionRejoinPin, error) {
	return intrusionRejoinReadContext(context.Background(), root, leaf, label, limit)
}

// Cancellation is cooperative between regular-file reads; no goroutine may retain
// a descriptor or SH lock after its caller returns. It does not weaken pin checks.
func intrusionRejoinReadContext(ctx context.Context, root *os.Root, leaf, label string, limit int64) ([]byte, intrusionRejoinPin, error) {
	missing := intrusionRejoinPin{Label: label}
	if e := ctx.Err(); e != nil {
		return nil, missing, e
	}
	before, e := root.Lstat(leaf)
	if errors.Is(e, os.ErrNotExist) {
		opened, oe := root.Stat(".")
		named, ne := os.Lstat(root.Name())
		if oe != nil || ne != nil || !os.SameFile(opened, named) || !hardeningJournalDirectoryInfo(named) {
			return nil, missing, errors.New("恢复缺失观察的原命名目录改变")
		}
		return nil, missing, nil
	}
	if e != nil || !hardeningFileInfo(before, true) || before.Size() < 0 || before.Size() > limit {
		return nil, missing, errors.New("恢复控制原文件不安全或超过固定容量")
	}
	f, e := openRootPathNoLinks(root, leaf, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, missing, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !intrusionCleanupRecordSame(before, opened) {
		return nil, missing, errors.New("恢复控制打开期间原文件改变")
	}
	raw, e := io.ReadAll(io.LimitReader(intrusionObservationReader{ctx, f}, limit+1))
	if ctx.Err() != nil {
		return nil, missing, ctx.Err()
	}
	after, ae := f.Stat()
	visible, ve := root.Lstat(leaf)
	anchor, re := root.Stat(".")
	named, ne := os.Lstat(root.Name())
	if e != nil || ae != nil || ve != nil || re != nil || ne != nil || !os.SameFile(anchor, named) || !hardeningJournalDirectoryInfo(named) || !intrusionCleanupRecordSame(before, after) || !intrusionCleanupRecordSame(before, visible) || int64(len(raw)) != before.Size() {
		return nil, missing, errors.New("恢复控制读取期间完整内容或命名身份改变")
	}
	pin, e := intrusionRejoinPinFor(label, before, raw)
	return raw, pin, e
}

func (s *Service) intrusionRejoinRoot(g intrusionBackendGuard, create bool) (*os.Root, error) {
	if !core.ValidID(g.ID) || !core.ValidID(g.Attempt) || g.ID == g.Attempt {
		return nil, errors.New("恢复控制缺完整原任务身份")
	}
	anchor, e := s.intrusionJournalRoot()
	if e != nil {
		return nil, e
	}
	defer anchor.Close()
	parent, _, e := intrusionBackendOpenPrivate(anchor, intrusionRejoinDirectory, create)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	f, e := parent.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(intrusionJournalRecords + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) > intrusionJournalRecords {
		return nil, errors.New("原恢复任务库存超限")
	}
	for _, entry := range entries {
		name := entry.Name()
		info, err := parent.Lstat(name)
		if len(name) != 65 || name[32] != '-' || !core.ValidID(name[:32]) || !core.ValidID(name[33:]) || err != nil || !hardeningJournalDirectoryInfo(info) || name[:32] == g.ID && name != intrusionBackendOperationName(g) {
			return nil, errors.New("原恢复库存含未知或另一尝试")
		}
	}
	if create && len(entries) >= intrusionJournalRecords {
		if _, e := parent.Lstat(intrusionBackendOperationName(g)); errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("原恢复任务库存已满，保留历史")
		}
	}
	root, _, e := intrusionBackendOpenPrivate(parent, intrusionBackendOperationName(g), create)
	if e != nil {
		return nil, e
	}
	opened, oe := root.Stat(".")
	visible, ve := parent.Lstat(intrusionBackendOperationName(g))
	baseOpen, boe := parent.Stat(".")
	baseName, bne := anchor.Lstat(intrusionRejoinDirectory)
	if oe != nil || ve != nil || boe != nil || bne != nil || !os.SameFile(opened, visible) || !os.SameFile(baseOpen, baseName) || !s.intrusionManifestAnchorCurrent(anchor) {
		root.Close()
		return nil, errors.New("原恢复控制命名祖先改变")
	}
	return root, nil
}

func intrusionRejoinInventory(root *os.Root, exclude string) ([]intrusionRejoinPin, error) {
	f, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(intrusionRejoinControlLimit + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) || len(entries) > intrusionRejoinControlLimit {
		return nil, errors.New("明确恢复控制超过固定16件容量")
	}
	pins := []intrusionRejoinPin{}
	for _, entry := range entries {
		id := entry.Name()
		info, err := root.Lstat(id)
		if !core.ValidID(id) || err != nil || !hardeningJournalDirectoryInfo(info) {
			return nil, errors.New("恢复控制库存含未知目录或链接")
		}
		child, _, err := intrusionBackendOpenPrivate(root, id, false)
		if err != nil {
			return nil, err
		}
		err = func() error {
			defer child.Close()
			d, e := child.Open(".")
			if e != nil {
				return e
			}
			items, e := d.ReadDir(9)
			d.Close()
			if e != nil && !errors.Is(e, io.EOF) || len(items) > 8 {
				return errors.New("原恢复控制含未知额外记录")
			}
			for _, item := range items {
				if !slices.Contains(append([]string{"checkpoint.json", "dispatch.json", "result.json"}, intrusionCurrentControlLeaves...), item.Name()) {
					return errors.New("原恢复控制文件名未知")
				}
			}
			if id == exclude {
				return nil
			}
			pin, e := intrusionRejoinPinFor("prior/"+id+"/", info, nil)
			if e != nil {
				return e
			}
			pins = append(pins, pin)
			leaves := []string{"checkpoint.json", "dispatch.json", "result.json"}
			for _, item := range items {
				if slices.Contains(intrusionCurrentControlLeaves, item.Name()) {
					leaves = append(leaves, intrusionCurrentControlLeaves...)
					break
				}
			}
			for _, leaf := range leaves {
				_, p, e := intrusionRejoinRead(child, leaf, "prior/"+id+"/"+leaf, intrusionBackendGuardBytes)
				if e != nil {
					return e
				}
				pins = append(pins, p)
			}
			return nil
		}()
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	return pins, nil
}

func (s *Service) intrusionRejoinOriginalPins(g intrusionBackendGuard, raw []byte, o intrusionTargetDetachObservation) ([]intrusionRejoinPin, error) {
	pins := []intrusionRejoinPin{}
	appendPin := func(label string, info os.FileInfo, data []byte) error {
		p, e := intrusionRejoinPinFor(label, info, data)
		if e == nil {
			pins = append(pins, p)
		}
		return e
	}
	for leaf, r := range o.records {
		if e := appendPin("module/"+leaf, r.info, r.backup.data); e != nil {
			return nil, e
		}
	}
	for _, r := range o.resumeSnapshot.records {
		if e := appendPin("module/"+r.leaf, r.info, r.backup.data); e != nil {
			return nil, e
		}
	}
	module, _, e := s.intrusionTicketRoot(g, false)
	if e != nil {
		return nil, e
	}
	defer module.Close()
	observer, _, e := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if e != nil {
		return nil, e
	}
	defer observer.Close()
	for _, pair := range []struct {
		root  *os.Root
		label string
	}{{module, "module/"}, {observer, "observer/"}} {
		info, e := pair.root.Stat(".")
		if e != nil {
			return nil, e
		}
		if e = appendPin(pair.label, info, nil); e != nil {
			return nil, e
		}
	}
	for _, leaf := range []string{"arm.json", "fence.json", "observation.json"} {
		_, p, e := intrusionRejoinRead(observer, leaf, "observer/"+leaf, intrusionBackendGuardBytes)
		if e != nil || !p.Exists {
			return nil, errors.New("原独立观察记录未完整保留")
		}
		pins = append(pins, p)
	}
	for _, leaf := range []string{"ticket-handoff.json", "dispatch.lock"} {
		_, p, e := intrusionRejoinRead(module, leaf, "module/"+leaf, intrusionBackendGuardBytes)
		if e != nil || !p.Exists {
			return nil, errors.New("原交接或执行锁未完整保留")
		}
		pins = append(pins, p)
	}
	anchor, e := s.intrusionJournalRoot()
	if e != nil {
		return nil, e
	}
	defer anchor.Close()
	current, p, e := intrusionRejoinRead(anchor, intrusionPendingName, "security/"+intrusionPendingName, intrusionBackendGuardBytes)
	if e != nil || !p.Exists || !bytes.Equal(current, raw) {
		return nil, errors.New("原pending完整记录改变")
	}
	pins = append(pins, p)
	slices.SortFunc(pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
	for i, p := range pins {
		if p.Label == "" || i > 0 && p.Label == pins[i-1].Label {
			return nil, errors.New("恢复原记录标签重复")
		}
	}
	return pins, nil
}

func (s *Service) intrusionRejoinControlPath(g intrusionBackendGuard, control string) string {
	return filepath.Join(s.Config.SecurityDir, intrusionRejoinDirectory, intrusionBackendOperationName(g), control)
}

// Kept local to read-only evidence; not a command adapter or a new write authority.
type intrusionObservationReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r intrusionObservationReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	n, e := r.reader.Read(p)
	if r.ctx.Err() != nil {
		return n, r.ctx.Err()
	}
	return n, e
}
