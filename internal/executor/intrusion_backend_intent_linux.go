//go:build linux

package executor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionBackendIntent struct {
	Format      int    `json:"format"`
	ID          string `json:"id"`
	Attempt     string `json:"attempt"`
	GuardSHA256 string `json:"guard_sha256"`
	Step        string `json:"step"`
	At          string `json:"at"`
}

// The general hardening reader deliberately caps its caller's limit at256KiB.
// Do not raise that shared contract. Only these two fixed guard filenames may
// use the separately bounded complete kernel/preparation image reader.
func intrusionBackendReadGuard(root *os.Root, name string) (fileBackup, error) {
	out := fileBackup{path: filepath.Join(root.Name(), name), mode: 0600}
	if name != intrusionPendingName && name != "guard.json" {
		return out, errors.New("旧动作guard读取不是固定文件")
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil || !hardeningFileInfo(info, true) || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > intrusionBackendGuardBytes {
		return out, errors.New("旧动作完整guard类型、身份、权限或容量异常")
	}
	f, err := openRootPathNoLinks(root, name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return out, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !intrusionUpgradeSame(info, opened) {
		return out, errors.New("旧动作guard打开期间改变")
	}
	raw, err := io.ReadAll(io.LimitReader(f, intrusionBackendGuardBytes+1))
	after, afterErr := f.Stat()
	visible, visibleErr := root.Lstat(name)
	anchor, anchorErr := root.Stat(".")
	named, namedErr := os.Lstat(root.Name())
	if err != nil || afterErr != nil || visibleErr != nil || anchorErr != nil || namedErr != nil || !os.SameFile(anchor, named) || !named.IsDir() || named.Mode()&os.ModeSymlink != 0 || !intrusionUpgradeSame(info, after) || !intrusionUpgradeSame(info, visible) || int64(len(raw)) != info.Size() {
		return out, errors.New("旧动作guard读取期间内容或命名身份改变")
	}
	out.data, out.mode = raw, info.Mode().Perm()
	out.owner, err = fileOwnerForInfo(info)
	out.existed = err == nil
	return out, err
}

// A missing pending file alone is never closure. Every retained backend
// operation must have its own complete immutable recovery and unchanged
// original evidence. This is historical admission, not current native health.
func (s *Service) intrusionBackendHistoryAdmission() error {
	return s.intrusionBackendClosedHistoryAdmission()
}

func intrusionBackendExclusiveWrite(root *os.Root, name string, raw []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return hardeningJournalSync(root)
}

func intrusionBackendOpenPrivate(parent *os.Root, name string, create bool) (*os.Root, bool, error) {
	info, err := parent.Lstat(name)
	created := false
	if errors.Is(err, os.ErrNotExist) && create {
		if err = parent.Mkdir(name, 0700); err != nil {
			return nil, false, err
		}
		created = true
		if err = hardeningJournalSync(parent); err != nil {
			return nil, false, err
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, false, err
	}
	if !hardeningJournalDirectoryInfo(info) {
		return nil, false, errors.New("旧动作执行历史目录身份异常，未修复")
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, false, err
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hardeningJournalDirectoryInfo(opened) {
		child.Close()
		return nil, false, errors.New("旧动作执行历史目录打开期间改变")
	}
	return child, created, nil
}

func (s *Service) intrusionBackendOperationCurrent(root *os.Root, g intrusionBackendGuard) error {
	parent, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer parent.Close()
	history, _, err := intrusionBackendOpenPrivate(parent, intrusionBackendOperations, false)
	if err != nil {
		return err
	}
	defer history.Close()
	info, err := history.Lstat(intrusionBackendOperationName(g))
	opened, openedErr := root.Stat(".")
	if err != nil || openedErr != nil || !hardeningJournalDirectoryInfo(info) || !hardeningJournalDirectoryInfo(opened) || !os.SameFile(info, opened) || !s.intrusionManifestAnchorCurrent(parent) {
		return errors.New("旧动作原尝试历史命名身份改变")
	}
	return nil
}

func (s *Service) intrusionBackendOperationRoot(g intrusionBackendGuard, create bool) (*os.Root, bool, error) {
	if !core.ValidID(g.ID) || !core.ValidID(g.Attempt) || g.ID == g.Attempt {
		return nil, false, errors.New("旧动作原尝试路径身份无效")
	}
	parent, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, false, err
	}
	defer parent.Close()
	history, _, err := intrusionBackendOpenPrivate(parent, intrusionBackendOperations, create)
	if err != nil {
		return nil, false, err
	}
	defer history.Close()
	// Bounded inventory, including incomplete/foreign evidence. Never prune it
	// or treat a partial original directory as a new writable attempt.
	dir, err := history.Open(".")
	if err != nil {
		return nil, false, err
	}
	entries, err := dir.ReadDir(intrusionJournalRecords + 1)
	dir.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > intrusionJournalRecords || create && len(entries) >= intrusionJournalRecords {
		return nil, false, errors.New("旧动作原尝试历史超过固定容量，未清理证据")
	}
	for _, entry := range entries {
		name := entry.Name()
		info, err := history.Lstat(name)
		if len(name) != 65 || name[32] != '-' || !core.ValidID(name[:32]) || !core.ValidID(name[33:]) || err != nil || !hardeningJournalDirectoryInfo(info) {
			return nil, false, errors.New("旧动作原尝试库存含未知条目")
		}
		if name[:32] == g.ID && name != intrusionBackendOperationName(g) {
			return nil, false, errors.New("旧动作原任务已绑定另一尝试，未自动生成替代操作")
		}
	}
	root, created, err := intrusionBackendOpenPrivate(history, intrusionBackendOperationName(g), create)
	if err != nil {
		return nil, false, err
	}
	if err = s.intrusionBackendOperationCurrent(root, g); err != nil {
		root.Close()
		return nil, false, err
	}
	return root, created, nil
}

func (s *Service) intrusionBackendOperationInitialize(lock *os.File, g intrusionBackendGuard, raw []byte) error {
	if err := s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return err
	}
	root, created, err := s.intrusionBackendOperationRoot(g, true)
	if err != nil {
		return err
	}
	defer root.Close()
	if !created {
		return errors.New("旧动作尝试目录已经存在，未修补或重新发布")
	}
	if err = intrusionBackendExclusiveWrite(root, "guard.json", raw); err != nil {
		return err
	}
	_, err = s.intrusionBackendIntentsRead(lock, g, raw)
	return err
}

func intrusionBackendIntentName(index int) string {
	return fmt.Sprintf("%02d-%s.intent.json", index+1, intrusionBackendSteps[index])
}

// A read is observation only. The presence of an intent proves an ambiguous
// dispatch boundary, NOT that a command ran or that it may run again.
func (s *Service) intrusionBackendIntentsRead(lock *os.File, g intrusionBackendGuard, raw []byte) ([]intrusionBackendIntent, error) {
	if err := s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return nil, err
	}
	root, _, err := s.intrusionBackendOperationRoot(g, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(6)
	dir.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > 5 {
		return nil, errors.New("旧动作原尝试证据超过固定步骤")
	}
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations, intrusionBackendOperationName(g))
	guard, err := intrusionBackendReadGuard(root, "guard.json")
	if err != nil || !guard.existed || guard.mode != 0600 || !bytes.Equal(guard.data, raw) {
		return nil, errors.New("旧动作原尝试缺少完整同一guard，未补写")
	}
	known := map[string]bool{"guard.json": true}
	for i := range intrusionBackendSteps {
		known[intrusionBackendIntentName(i)] = true
	}
	for _, entry := range entries {
		if !known[entry.Name()] {
			return nil, errors.New("旧动作原尝试含未知证据，未忽略")
		}
	}
	out := []intrusionBackendIntent{}
	gap := false
	previous := g.StartedAt
	for i, step := range intrusionBackendSteps {
		name := intrusionBackendIntentName(i)
		file, err := hardeningReadBackupLimit(root, name, filepath.Join(base, name), true, 4096)
		if err != nil {
			return nil, err
		}
		if !file.existed {
			gap = true
			continue
		}
		var intent intrusionBackendIntent
		if gap || file.mode != 0600 || decodeIntrusionV2JSON(file.data, &intent) != nil || intent.Format != 1 || intent.ID != g.ID || intent.Attempt != g.Attempt || intent.GuardSHA256 != hardeningJournalDigest(raw) || !intrusionBackendDigestValid(intent.GuardSHA256) || intent.Step != step || !hardeningCanonicalTime(intent.At) || intent.At < previous {
			return nil, errors.New("旧动作原尝试意图身份、顺序、摘要或时间不完整")
		}
		canonical, err := intrusionBackendGuardEncode(intent)
		if err != nil || !bytes.Equal(canonical, file.data) {
			return nil, errors.New("旧动作原尝试意图不是原完整规范记录")
		}
		previous = intent.At
		out = append(out, intent)
	}
	if err = s.intrusionBackendOperationCurrent(root, g); err != nil {
		return nil, err
	}
	if err = s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) intrusionBackendIntentStore(lock *os.File, g intrusionBackendGuard, raw []byte, step string) error {
	if g.Protection != nil || g.Format != 1 {
		return errors.New("受保护Startup尚未启用后端切换协议，未通过旧步骤派发")
	}
	if err := s.intrusionBackendObserverDispatchAdmission(g, raw); err != nil {
		return err
	}
	index := intrusionBackendStepIndex(step)
	if index < 0 {
		return errors.New("旧动作变更步骤不是固定操作")
	}
	current, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil {
		return err
	}
	if len(current) != index {
		return errors.New("旧动作原步骤已派发或前序未绑定，未重放未知结果")
	}
	intent := intrusionBackendIntent{Format: 1, ID: g.ID, Attempt: g.Attempt, GuardSHA256: hardeningJournalDigest(raw), Step: step, At: core.Now()}
	if intent.At < g.StartedAt || len(current) > 0 && intent.At < current[len(current)-1].At {
		return errors.New("当前时钟早于原执行记录，未改写历史")
	}
	encoded, err := intrusionBackendGuardEncode(intent)
	if err != nil {
		return err
	}
	root, _, err := s.intrusionBackendOperationRoot(g, false)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = s.intrusionBackendOperationCurrent(root, g); err != nil {
		return err
	}
	if err = intrusionBackendExclusiveWrite(root, intrusionBackendIntentName(index), encoded); err != nil {
		return err
	}
	after, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil || len(after) != index+1 || after[index] != intent {
		return errors.New("旧动作原步骤持久化后不能核对；未知写入保留，不重试")
	}
	return nil
}
