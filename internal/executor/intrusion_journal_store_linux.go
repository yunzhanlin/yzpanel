//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionPendingName = "intrusion.pending.json"
const intrusionJournalDirectory = "intrusion-transactions"
const intrusionMutationLockName = "intrusion-configuration.lock"
const intrusionJournalRecords = 128

var intrusionJournalTemporary = regexp.MustCompile(`^\.intrusion-terminal-[a-f0-9]{32}\.tmp$`)

type intrusionJournalTerminal struct {
	Format        int                  `json:"format"`
	State         string               `json:"state"`
	PlanSHA256    string               `json:"plan_sha256"`
	Plan          intrusionJournalPlan `json:"plan"`
	FinishedAt    string               `json:"finished_at"`
	RecoveryJobID string               `json:"recovery_job_id"`
}

func intrusionJournalTerminalDecode(raw []byte, id string) (intrusionJournalTerminal, error) {
	var record intrusionJournalTerminal
	if len(raw) < 1 || len(raw) > intrusionJournalBytes || decodeIntrusionV2JSON(raw, &record) != nil || record.Format != 1 || record.Plan.ID != id || (record.State != "committed" && record.State != "rolled_back") || !hardeningCanonicalTime(record.FinishedAt) || record.FinishedAt < record.Plan.StartedAt {
		return record, errors.New("入侵防护终态格式、原任务、状态或时间不可核对")
	}
	if record.RecoveryJobID != "" && (!core.ValidID(record.RecoveryJobID) || record.RecoveryJobID == id || record.State != "rolled_back") {
		return record, errors.New("入侵防护终态恢复任务身份冲突")
	}
	plan, err := intrusionJournalEncode(record.Plan)
	if err != nil || hardeningJournalDigest(plan) != record.PlanSHA256 {
		return record, errors.New("入侵防护终态不属于原完整计划摘要")
	}
	canonical, err := intrusionJournalEncode(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return record, errors.New("入侵防护终态不是原完整规范记录")
	}
	targetVersion := intrusionPlanVersion(record.Plan)
	// The original 1.1.0 writer emitted Format 2 plans. Only this sealed
	// terminal record can use that target when re-deriving its exact bytes.
	if record.Plan.Format == 2 && record.Plan.TargetVersion == "1.1.0" {
		targetVersion = "1.1.0"
	}
	if err := intrusionJournalValidateVersion(record.Plan, targetVersion); err != nil {
		return record, err
	}
	return record, nil
}

func (s *Service) intrusionJournalRoot() (*os.Root, error) {
	if err := s.wafOwnedDirectory(s.Config.SecurityDir, false); err != nil {
		return nil, err
	}
	return s.intrusionManifestDirectory()
}

func (s *Service) intrusionJournalPending() (intrusionJournalPlan, []byte, error) {
	var plan intrusionJournalPlan
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return plan, nil, err
	}
	defer root.Close()
	file, err := hardeningReadBackupLimit(root, intrusionPendingName, filepath.Join(s.Config.SecurityDir, intrusionPendingName), true, intrusionJournalBytes)
	if err != nil {
		return plan, nil, err
	}
	if !file.existed {
		return plan, nil, os.ErrNotExist
	}
	if file.mode != 0600 {
		return plan, nil, errors.New("入侵防护待恢复事务不是0600私有记录，未修复")
	}
	plan, err = intrusionJournalDecode(file.data)
	return plan, file.data, err
}

// Opening a lock never repairs an existing inode or chmods the shared security
// root. Its legitimate 0750/0755 mode must remain available to other modules.
func (s *Service) intrusionMutationLock() (*os.File, error) {
	return s.intrusionMutationLockAdmission(context.Background(), 0)
}

// Admission may wait for a read-only workspace observation, never for another
// writer. It precedes inventory, plan creation and all system operations. Only
// flock acquisition is attempted again; no job, plan, RPC or SET is replayed.
func (s *Service) intrusionMutationLockContext(ctx context.Context) (*os.File, error) {
	return s.intrusionMutationLockAdmission(ctx, 8*time.Second)
}

func (s *Service) intrusionMutationLockAdmission(ctx context.Context, wait time.Duration) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	info, err := root.Lstat(intrusionMutationLockName)
	if errors.Is(err, os.ErrNotExist) {
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil {
		return nil, err
	} else if !intrusionManifestRecordInfo(info) || info.Mode().Perm() != 0600 {
		return nil, errors.New("入侵防护锁身份、链接数或权限异常，未修复")
	}
	f, err := root.OpenFile(intrusionMutationLockName, flags, 0600)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	visible, visibleErr := root.Lstat(intrusionMutationLockName)
	if err != nil || visibleErr != nil || !intrusionManifestRecordInfo(opened) || opened.Mode().Perm() != 0600 || !os.SameFile(opened, visible) || (info != nil && !os.SameFile(info, opened)) || !s.intrusionManifestAnchorCurrent(root) {
		f.Close()
		return nil, errors.New("入侵防护锁命名身份变化")
	}
	if wait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	accepted := false
	defer func() {
		if !accepted {
			f.Close()
		}
	}()
	current := func() error {
		opened, openErr := f.Stat()
		visible, visibleErr := root.Lstat(intrusionMutationLockName)
		if openErr != nil || visibleErr != nil || !intrusionManifestRecordInfo(opened) || !intrusionManifestRecordInfo(visible) || opened.Mode().Perm() != 0600 || visible.Mode().Perm() != 0600 || !os.SameFile(opened, visible) || !s.intrusionManifestAnchorCurrent(root) {
			return errors.New("入侵防护等待期间原锁或父级身份改变；未采用替代锁")
		}
		return ctx.Err()
	}
	for {
		if err := current(); err != nil {
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if err := current(); err != nil {
				return nil, err
			}
			accepted = true
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return nil, errors.Join(errors.New("入侵防护锁获取失败；未修改或重放"), err)
		}
		if wait <= 0 {
			return nil, errors.New("另一个入侵防护变更或只读观察尚未结束；未重放")
		}
		// A shared probe distinguishes an active writer from observers. Do not
		// hold SH while waiting: that would prevent every writer's admission.
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			return nil, errors.New("另一个入侵防护变更尚未结束，未等待或重放")
		}
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
			return nil, errors.Join(errors.New("入侵防护观察探针无法释放；未修改"), err)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.Join(errors.New("入侵防护等待只读观察结束超时或已取消；未创建事务或重放"), ctx.Err())
		case <-timer.C:
		}
	}
}

func (s *Service) intrusionJournalRequireLock(f *os.File) error {
	if f == nil {
		return errors.New("入侵防护事务缺少原独占锁")
	}
	flags, flagErr := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	if flagErr != nil || flags&unix.O_ACCMODE != unix.O_RDWR {
		return errors.New("入侵防护只读观察描述符不能转换为变更权限")
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	opened, err := f.Stat()
	visible, visibleErr := root.Lstat(intrusionMutationLockName)
	if err != nil || visibleErr != nil || !intrusionManifestRecordInfo(opened) || opened.Mode().Perm() != 0600 || !os.SameFile(opened, visible) || !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("入侵防护事务独占锁命名身份变化")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("入侵防护事务未取得原命名独占锁")
	}
	return nil
}

func (s *Service) intrusionJournalArchiveRoot(create bool) (*os.Root, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(intrusionJournalDirectory)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, nil
		}
		if err = root.Mkdir(intrusionJournalDirectory, 0700); err != nil {
			return nil, err
		}
		if err = hardeningJournalSync(root); err != nil {
			return nil, err
		}
		info, err = root.Lstat(intrusionJournalDirectory)
	}
	if err != nil {
		return nil, err
	}
	if !hardeningJournalDirectoryInfo(info) {
		return nil, errors.New("入侵防护事务归档目录身份或权限异常，未修复")
	}
	child, err := root.OpenRoot(intrusionJournalDirectory)
	if err != nil {
		return nil, err
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hardeningJournalDirectoryInfo(opened) || !s.intrusionManifestAnchorCurrent(root) {
		child.Close()
		return nil, errors.New("入侵防护事务归档目录打开期间变化")
	}
	return child, nil
}

type intrusionJournalInventory struct {
	Records        map[string]intrusionJournalTerminal
	TemporaryFiles int
	Bytes          int64
}

// Unknown, partial and over-capacity evidence never becomes "not installed" or
// success. Private incomplete write temporaries are retained, never cleaned up.
func (s *Service) intrusionJournalInventoryRead() (intrusionJournalInventory, error) {
	return s.intrusionJournalInventoryReadContext(context.Background())
}

func (s *Service) intrusionJournalInventoryReadContext(ctx context.Context) (intrusionJournalInventory, error) {
	if e := ctx.Err(); e != nil {
		return intrusionJournalInventory{}, e
	}
	if err := s.intrusionBackendClosedHistoryAdmissionContext(ctx); err != nil {
		return intrusionJournalInventory{Records: map[string]intrusionJournalTerminal{}}, err
	}
	return s.intrusionJournalInventoryObserveContext(ctx)
}

// Observation alone cannot authorize a writer. The workspace may show a
// closed backend recovery while its separate cross-module history admission
// is still blocked; all mutation callers retain InventoryRead above.
func (s *Service) intrusionJournalInventoryObserve() (intrusionJournalInventory, error) {
	return s.intrusionJournalInventoryObserveContext(context.Background())
}

func (s *Service) intrusionJournalInventoryObserveContext(ctx context.Context) (intrusionJournalInventory, error) {
	if e := ctx.Err(); e != nil {
		return intrusionJournalInventory{}, e
	}
	out := intrusionJournalInventory{Records: map[string]intrusionJournalTerminal{}}
	root, err := s.intrusionJournalArchiveRoot(false)
	if err != nil || root == nil {
		return out, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return out, err
	}
	entries, err := dir.ReadDir(intrusionJournalRecords*2 + 1)
	dir.Close()
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > intrusionJournalRecords*2 {
		return out, errors.New("入侵防护完整事务库存超过固定容量")
	}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return intrusionJournalInventory{}, e
		}
		name := entry.Name()
		if intrusionJournalTemporary.MatchString(name) {
			info, err := root.Lstat(name)
			if err != nil || !intrusionManifestRecordInfo(info) || info.Mode().Perm() != 0600 || info.Size() < 0 || info.Size() > intrusionJournalBytes {
				return out, errors.New("入侵防护私有临时证据类型、身份或容量异常")
			}
			out.TemporaryFiles++
			out.Bytes += info.Size()
			if out.TemporaryFiles > intrusionJournalRecords {
				return out, errors.New("入侵防护临时证据库存已满，未删除证据")
			}
			continue
		}
		if len(name) != 37 || name[32:] != ".json" || !core.ValidID(name[:32]) {
			return out, errors.New("入侵防护事务库存含未知条目，未忽略或删除")
		}
		file, err := hardeningReadBackupLimit(root, name, filepath.Join(s.Config.SecurityDir, intrusionJournalDirectory, name), true, intrusionJournalBytes)
		if err != nil || !file.existed || file.mode != 0600 {
			return out, errors.New("入侵防护完整终态身份、权限或容量无法核对")
		}
		record, err := intrusionJournalTerminalDecode(file.data, name[:32])
		if err != nil {
			return out, err
		}
		out.Records[record.Plan.ID] = record
		out.Bytes += int64(len(file.data))
		if len(out.Records) > intrusionJournalRecords || out.Bytes > 16<<20 {
			return out, errors.New("入侵防护完整事务库存已满，未删除恢复证据")
		}
	}
	if out.Bytes > 16<<20 {
		return out, errors.New("入侵防护事务库存字节预算已满")
	}
	if err := s.intrusionJournalArchiveCurrent(root); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Service) intrusionJournalRequireClosed() error {
	_, _, err := s.intrusionJournalPending()
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("存在未闭合的入侵防护事务；须按原任务和完整摘要显式恢复，未重放变更")
	}
	_, err = s.intrusionJournalInventoryRead()
	return err
}

// The original, exclusively created and fsynced pending record must be verified
// BEFORE the caller may write a Jail, reload anything or change kernel rules.
// Every preparation failure retains any partial evidence and forbids mutation.
func (s *Service) intrusionJournalPrepare(lock *os.File, plan intrusionJournalPlan) ([]byte, error) {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
		return nil, err
	}
	if err := intrusionJournalValidate(plan); err != nil {
		return nil, err
	}
	if err := s.intrusionJournalRequireClosed(); err != nil {
		return nil, err
	}
	inventory, err := s.intrusionJournalInventoryRead()
	if err != nil {
		return nil, err
	}
	if _, exists := inventory.Records[plan.ID]; exists {
		return nil, errors.New("入侵防护原任务已有完整终态，未重新准备或重放")
	}
	if len(inventory.Records) >= intrusionJournalRecords || inventory.Bytes > 16<<20-intrusionJournalBytes {
		return nil, errors.New("入侵防护恢复证据容量不足，未删除原记录")
	}
	archive, err := s.intrusionJournalArchiveRoot(true)
	if err != nil {
		return nil, err
	}
	archive.Close()
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := intrusionJournalEncode(plan)
	if err != nil {
		return nil, err
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return nil, errors.New("入侵防护准备根目录身份已变化")
	}
	f, err := root.OpenFile(intrusionPendingName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = hardeningJournalSync(root); err != nil {
		return nil, err
	}
	if !s.intrusionManifestAnchorCurrent(root) {
		return nil, errors.New("入侵防护准备持久化后根目录身份变化，未执行系统变更")
	}
	got, again, err := s.intrusionJournalPending()
	if err != nil || got.ID != plan.ID || !bytes.Equal(raw, again) {
		return nil, errors.New("入侵防护原计划持久化后不能完整核对，未执行系统变更")
	}
	return raw, nil
}
