//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

type intrusionTicketBinding struct {
	Format       int    `json:"format"`
	ID           string `json:"id"`
	Attempt      string `json:"attempt"`
	GuardSHA256  string `json:"guard_sha256"`
	ModuleSHA256 string `json:"module_sha256"`
	ArmSHA256    string `json:"arm_sha256"`
	LeaseDevice  uint64 `json:"lease_device"`
	LeaseInode   uint64 `json:"lease_inode"`
}

func (s *Service) intrusionTicketRoot(g intrusionBackendGuard, create bool) (*os.Root, bool, error) {
	if !core.ValidID(g.ID) || !core.ValidID(g.Attempt) || g.ID == g.Attempt {
		return nil, false, errors.New("封禁交接目录身份无效")
	}
	anchor, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, false, err
	}
	defer anchor.Close()
	parent, _, err := intrusionBackendOpenPrivate(anchor, intrusionBackendTicketDirectory, create)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !s.intrusionManifestAnchorCurrent(anchor) {
				return nil, false, errors.New("封禁交接根缺失观察不可信")
			}
			if _, again := anchor.Lstat(intrusionBackendTicketDirectory); !errors.Is(again, os.ErrNotExist) {
				return nil, false, errors.New("封禁交接根缺失观察改变")
			}
		}
		return nil, false, err
	}
	defer parent.Close()
	parentCurrent := func() bool {
		named, e := anchor.Lstat(intrusionBackendTicketDirectory)
		opened, oe := parent.Stat(".")
		return e == nil && oe == nil && hardeningJournalDirectoryInfo(named) && hardeningJournalDirectoryInfo(opened) && os.SameFile(named, opened) && s.intrusionManifestAnchorCurrent(anchor)
	}
	f, err := parent.Open(".")
	if err != nil {
		return nil, false, err
	}
	entries, err := f.ReadDir(intrusionJournalRecords + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > intrusionJournalRecords || create && len(entries) >= intrusionJournalRecords {
		return nil, false, errors.New("封禁交接原历史超过固定容量")
	}
	for _, entry := range entries {
		name := entry.Name()
		info, e := parent.Lstat(name)
		if len(name) != 65 || name[32] != '-' || !core.ValidID(name[:32]) || !core.ValidID(name[33:]) || e != nil || !hardeningJournalDirectoryInfo(info) || name[:32] == g.ID && name != intrusionBackendOperationName(g) {
			return nil, false, errors.New("封禁交接原历史含未知或另一尝试")
		}
	}
	child, created, err := intrusionBackendOpenPrivate(parent, intrusionBackendOperationName(g), create)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !parentCurrent() {
				return nil, false, errors.New("原封禁交接目录缺失观察的父目录改变")
			}
			if _, again := parent.Lstat(intrusionBackendOperationName(g)); !errors.Is(again, os.ErrNotExist) {
				return nil, false, errors.New("原封禁交接目录缺失观察改变")
			}
		}
		return nil, false, err
	}
	if !parentCurrent() {
		child.Close()
		return nil, false, errors.New("封禁交接命名根改变")
	}
	return child, created, nil
}

func intrusionTicketLeaseInfo(info os.FileInfo, binding intrusionTicketBinding) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0600 && info.Size() == 0 && st.Uid == 0 && st.Gid == 0 && st.Nlink == 1 && uint64(st.Dev) == binding.LeaseDevice && st.Ino == binding.LeaseInode
}

// Publication happens once under the original EX and stage intent. Binding
// seals the lease INODE, not only its pathname; replacing a leased inode can
// never make a second, unlocked inode look like drained original work.
func (s *Service) publishIntrusionTicketAction(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (intrusionTicketBinding, error) {
	var binding intrusionTicketBinding
	intents, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil || len(intents) != 1 || intents[0].Step != "stage" {
		return binding, errors.New("封禁交接发布缺少原唯一stage意图")
	}
	if err = s.intrusionBackendObserverDispatchAdmission(g, raw); err != nil {
		return binding, err
	}
	arm, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil || arm.GuardSHA256 != hardeningJournalDigest(raw) {
		return binding, errors.New("封禁交接发布缺少原独立观察arm")
	}
	if err = s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
		return binding, err
	}
	armRaw, err := intrusionBackendArmEncode(arm)
	if err != nil {
		return binding, err
	}
	if err = ctx.Err(); err != nil {
		return binding, err
	}
	source, err := renderIntrusionTicketAction(g, raw)
	if err != nil {
		return binding, err
	}
	root, created, err := s.intrusionTicketRoot(g, true)
	if err != nil {
		return binding, err
	}
	defer root.Close()
	if !created {
		return binding, errors.New("原封禁交接目录已存在，未补写或重放发布")
	}
	if err = intrusionBackendExclusiveWrite(root, "dispatch.lock", nil); err != nil {
		return binding, err
	}
	info, err := root.Lstat("dispatch.lock")
	if err != nil {
		return binding, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return binding, errors.New("封禁交接执行锁缺少内核身份")
	}
	binding = intrusionTicketBinding{1, g.ID, g.Attempt, hardeningJournalDigest(raw), hardeningJournalDigest(source), hardeningJournalDigest(armRaw), uint64(st.Dev), st.Ino}
	if !intrusionTicketLeaseInfo(info, binding) {
		return binding, errors.New("封禁交接执行锁身份异常")
	}
	encoded, err := intrusionBackendGuardEncode(binding)
	if err != nil {
		return binding, err
	}
	if err = intrusionBackendExclusiveWrite(root, "binding.json", encoded); err != nil {
		return binding, err
	}
	// No module can be registered before the original lock binding is durable.
	if err = intrusionBackendExclusiveWrite(root, "ticket-action.py", source); err != nil {
		return binding, err
	}
	if _, err = s.readIntrusionTicketBinding(root, g, raw); err != nil {
		return binding, err
	}
	if err = ctx.Err(); err != nil {
		return binding, err
	}
	if err = s.intrusionBackendObserverWaiting(ctx, arm); err != nil {
		return binding, err
	}
	return binding, nil
}

func (s *Service) readIntrusionTicketBinding(root *os.Root, g intrusionBackendGuard, raw []byte) (intrusionTicketBinding, error) {
	var binding intrusionTicketBinding
	base := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	record, err := hardeningReadBackupLimit(root, "binding.json", filepath.Join(base, "binding.json"), true, 8192)
	if err != nil || !record.existed || record.mode != 0600 || decodeIntrusionV2JSON(record.data, &binding) != nil {
		return binding, errors.New("封禁交接缺少原完整锁绑定")
	}
	encoded, err := intrusionBackendGuardEncode(binding)
	if err != nil || !bytes.Equal(encoded, record.data) || binding.Format != 1 || binding.ID != g.ID || binding.Attempt != g.Attempt || binding.GuardSHA256 != hardeningJournalDigest(raw) || !intrusionBackendDigestValid(binding.ModuleSHA256) || binding.LeaseInode == 0 {
		return binding, errors.New("封禁交接锁绑定不是原规范记录")
	}
	arm, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil {
		return binding, err
	}
	armRaw, err := intrusionBackendArmEncode(arm)
	if err != nil || !intrusionBackendDigestValid(binding.ArmSHA256) || hardeningJournalDigest(armRaw) != binding.ArmSHA256 || arm.GuardSHA256 != binding.GuardSHA256 {
		return binding, errors.New("封禁交接原独立arm绑定改变")
	}
	expected, err := renderIntrusionTicketAction(g, raw)
	if err != nil || hardeningJournalDigest(expected) != binding.ModuleSHA256 {
		return binding, errors.New("封禁交接锁绑定未对应原固定程序")
	}
	module, err := hardeningReadBackupLimit(root, "ticket-action.py", filepath.Join(base, "ticket-action.py"), true, 256<<10)
	if err != nil || !module.existed || module.mode != 0600 || !bytes.Equal(module.data, expected) {
		return binding, errors.New("封禁交接原程序改变或发布不完整")
	}
	return binding, nil
}

// Read-only EX drain after a durable fence. No native command, file creation,
// repair, ticket replay or deadline extension occurs here. Keep the returned
// fd locked until classification/reconciliation has finished.
func (s *Service) drainIntrusionTicketDispatch(ctx context.Context, lock *os.File, g intrusionBackendGuard, raw []byte) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return nil, err
	}
	root, _, err := s.intrusionTicketRoot(g, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	binding, err := s.readIntrusionTicketBinding(root, g, raw)
	if err != nil {
		return nil, err
	}
	before, err := root.Lstat("dispatch.lock")
	if err != nil || !intrusionTicketLeaseInfo(before, binding) {
		return nil, errors.New("封禁交接执行锁不等于原封存inode")
	}
	file, err := root.OpenFile("dispatch.lock", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	opened, err := file.Stat()
	named, nameErr := root.Lstat("dispatch.lock")
	if err != nil || nameErr != nil || !intrusionTicketLeaseInfo(opened, binding) || !intrusionTicketLeaseInfo(named, binding) || !os.SameFile(before, opened) || !os.SameFile(before, named) {
		return nil, errors.New("等待服务端执行结束时原锁inode改变")
	}
	again, err := s.readIntrusionTicketBinding(root, g, raw)
	if err != nil || again != binding {
		return nil, errors.New("等待服务端执行结束时原发布绑定改变")
	}
	current, _, err := s.intrusionTicketRoot(g, false)
	if err != nil {
		return nil, err
	}
	defer current.Close()
	oldInfo, _ := root.Stat(".")
	nowInfo, _ := current.Stat(".")
	if oldInfo == nil || nowInfo == nil || !os.SameFile(oldInfo, nowInfo) {
		return nil, errors.New("等待执行结束时原交接目录改变")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return file, nil
}
