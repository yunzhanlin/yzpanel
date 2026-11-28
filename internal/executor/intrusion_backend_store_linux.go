//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func (s *Service) intrusionBackendArchive(create bool) (*os.Root, error) {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(intrusionBackendPlanDirectory)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, nil
		}
		if err = root.Mkdir(intrusionBackendPlanDirectory, 0700); err != nil {
			return nil, err
		}
		if err = hardeningJournalSync(root); err != nil {
			return nil, err
		}
		info, err = root.Lstat(intrusionBackendPlanDirectory)
	}
	if err != nil {
		return nil, err
	}
	if !hardeningJournalDirectoryInfo(info) {
		return nil, errors.New("旧动作计划目录身份或权限异常，未修复")
	}
	child, err := root.OpenRoot(intrusionBackendPlanDirectory)
	if err != nil {
		return nil, err
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(opened, info) || !s.intrusionManifestAnchorCurrent(root) {
		child.Close()
		return nil, errors.New("旧动作计划目录打开期间变化")
	}
	return child, nil
}

func (s *Service) intrusionBackendArchiveCurrent(child *os.Root) error {
	root, err := s.intrusionJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	visible, err := root.Lstat(intrusionBackendPlanDirectory)
	opened, openErr := child.Stat(".")
	if err != nil || openErr != nil || !hardeningJournalDirectoryInfo(visible) || !hardeningJournalDirectoryInfo(opened) || !os.SameFile(visible, opened) || !s.intrusionManifestAnchorCurrent(root) {
		return errors.New("旧动作计划目录命名身份变化")
	}
	return nil
}

func (s *Service) intrusionBackendInventory(root *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{}
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(intrusionJournalRecords + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > intrusionJournalRecords {
		return nil, errors.New("旧动作计划库存超过固定容量")
	}
	var total int
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != 37 || name[32:] != ".json" || !core.ValidID(name[:32]) {
			return nil, errors.New("旧动作计划库存有未知证据，未忽略或删除")
		}
		file, err := hardeningReadBackupLimit(root, name, filepath.Join(s.Config.SecurityDir, intrusionBackendPlanDirectory, name), true, intrusionJournalBytes)
		if err != nil || !file.existed || file.mode != 0600 {
			return nil, errors.New("旧动作原计划文件身份或容量异常")
		}
		if _, err = intrusionBackendPlanDecode(file.data, name[:32]); err != nil {
			return nil, err
		}
		total += len(file.data)
		if total > 16<<20 {
			return nil, errors.New("旧动作计划总容量已满，未清理原证据")
		}
		files[name[:32]] = file.data
	}
	if err = s.intrusionBackendArchiveCurrent(root); err != nil {
		return nil, err
	}
	return files, nil
}

func (s *Service) intrusionBackendPlanRead(id string) (intrusionBackendPlan, []byte, error) {
	var plan intrusionBackendPlan
	if !core.ValidID(id) {
		return plan, nil, errors.New("旧动作原任务身份无效")
	}
	root, err := s.intrusionBackendArchive(false)
	if err != nil {
		return plan, nil, err
	}
	if root == nil {
		return plan, nil, os.ErrNotExist
	}
	defer root.Close()
	files, err := s.intrusionBackendInventory(root)
	if err != nil {
		return plan, nil, err
	}
	raw, exists := files[id]
	if !exists {
		return plan, nil, os.ErrNotExist
	}
	plan, err = intrusionBackendPlanDecode(raw, id)
	return plan, raw, err
}

// Exclusive creation retains even a partial original. No rename/overwrite,
// cleanup or clock/label refresh is allowed. This store is preparation evidence
// only; it deliberately does not create an active pending mutation latch.
func (s *Service) intrusionBackendPlanStore(lock *os.File, plan intrusionBackendPlan) ([]byte, error) {
	if err := s.intrusionJournalRequireLock(lock); err != nil {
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
		return nil, errors.New("原任务已属于另一入侵防护事务，未改作基础迁移")
	}
	raw, err := intrusionJournalEncode(plan)
	if err != nil {
		return nil, err
	}
	if _, err = intrusionBackendPlanDecode(raw, plan.ID); err != nil {
		return nil, err
	}
	root, err := s.intrusionBackendArchive(true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files, err := s.intrusionBackendInventory(root)
	if err != nil {
		return nil, err
	}
	if old, exists := files[plan.ID]; exists {
		if !bytes.Equal(old, raw) {
			return nil, errors.New("原任务已绑定不同完整计划，未覆盖或重新采样")
		}
		return old, nil
	}
	total := 0
	for _, old := range files {
		total += len(old)
	}
	if len(files) >= intrusionJournalRecords || total > 16<<20-intrusionJournalBytes {
		return nil, errors.New("旧动作原计划留存容量不足，未删除历史")
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return nil, err
	}
	if err = s.intrusionBackendArchiveCurrent(root); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(plan.ID+".json", os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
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
	if err = s.intrusionBackendArchiveCurrent(root); err != nil {
		return nil, err
	}
	_, again, err := s.intrusionBackendPlanRead(plan.ID)
	if err != nil || !bytes.Equal(again, raw) {
		return nil, errors.New("旧动作原计划持久化后不能完整核对，未执行系统变更")
	}
	return raw, nil
}

func (s *Service) observeIntrusionBackend(ctx context.Context) (intrusionBackendObservation, error) {
	var ob intrusionBackendObservation
	read := s.intrusionReadOnlySession(ctx)
	raw, err := read("/usr/bin/systemctl", "show", "fail2ban.service", "--property=MainPID,ActiveState")
	if err != nil {
		return ob, err
	}
	pid, err := intrusionFail2banProcess(raw)
	if err != nil {
		return ob, err
	}
	start, err := intrusionReadProcessStart(read)
	if err != nil {
		return ob, err
	}
	ob.Legacy, err = s.readIntrusionLegacyAction(ctx, pid, start)
	if err != nil {
		return ob, err
	}
	ob.Settings, err = intrusionRuntimeLimits(read)
	if err != nil {
		return ob, err
	}
	raw, err = read("/usr/bin/fail2ban-client", "get", "sshd", "journalmatch")
	if err != nil {
		return ob, err
	}
	ob.JournalMatch, err = intrusionRuntimeJournalMatch(raw)
	if err != nil {
		return ob, err
	}
	ob.FilterMetadata, err = intrusionReadFilterMetadata(read)
	if err != nil {
		return ob, err
	}
	raw, err = read("/usr/bin/fail2ban-client", "get", "sshd", "maxmatches")
	if err != nil {
		return ob, err
	}
	ob.MaxMatches, err = strconv.Atoi(strings.TrimSuffix(raw, "\n"))
	if err != nil || raw != strconv.Itoa(ob.MaxMatches)+"\n" {
		return ob, errors.New("原匹配容量不规范")
	}
	rows, err := s.readIntrusionLiveBans(ctx, pid, start)
	if err != nil {
		return ob, err
	}
	ob.Timing = intrusionLiveBanWire{Format: 1, PID: pid, ProcessStart: start, Version: ob.Legacy.Version, Bans: []string{}}
	for _, row := range rows {
		ob.Timing.Bans = append(ob.Timing.Bans, row.Address.String()+" \t"+row.StartLabel+" + "+strconv.FormatInt(row.Duration, 10)+" = "+row.EndLabel)
	}
	return s.completeIntrusionBackendFiles(ctx, ob)
}

// Complete disk, actual SSH listeners and offline configuration without any
// Fail2ban wire access. Safe to call while the membership/native lease is held.
func (s *Service) completeIntrusionBackendFiles(ctx context.Context, ob intrusionBackendObservation) (intrusionBackendObservation, error) {
	read := func(program string, args ...string) (string, error) { return s.Config.Run(ctx, program, args...) }
	var raw string
	var err error
	raw, err = read("/usr/sbin/sshd", "-T")
	if err != nil {
		return ob, err
	}
	ob.SSHPorts, err = intrusionSSHDPorts(raw)
	if err != nil {
		return ob, err
	}
	raw, err = read("/usr/bin/ss", "-H", "-ltnp")
	if err != nil {
		return ob, err
	}
	listening, err := intrusionListeningPorts(raw)
	if err != nil || !reflect.DeepEqual(listening, ob.SSHPorts) {
		return ob, errors.New("实际SSH监听与配置不一致")
	}
	ob.Configuration, err = s.readIntrusionConfigurationTree(ctx)
	if err != nil {
		return ob, err
	}
	files, err := s.intrusionJournalCurrentFiles()
	if err != nil {
		return ob, err
	}
	for _, file := range files {
		ob.ManagedFiles = append(ob.ManagedFiles, hardeningJournalFromBackup(file))
	}
	directory := s.systemPath("/etc/fail2ban/jail.d")
	if err = s.wafOwnedDirectory(directory, false); err != nil {
		return ob, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ob, err
	}
	defer root.Close()
	factory, err := hardeningReadBackupLimit(root, intrusionFactoryBaseName, filepath.Join(directory, intrusionFactoryBaseName), false, 16<<10)
	if err != nil {
		return ob, err
	}
	ob.FactoryFile = hardeningJournalFromBackup(factory)
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err = s.Config.Run(bounded, "/usr/bin/python3", "-I", "-B", "-c", intrusionConfigurationDumpScript)
	if err != nil || bounded.Err() != nil {
		return ob, errors.New("原基础配置完整测试未完成，未重试或运行配置流")
	}
	ob.EffectiveDump = []byte(raw)
	return ob, nil
}

func (s *Service) prepareIntrusionBackendPlan(ctx context.Context, lock *os.File) (intrusionBackendPlan, []byte, error) {
	var plan intrusionBackendPlan
	id, err := intrusionOriginalJob(ctx)
	if err != nil {
		return plan, nil, err
	}
	if err = s.intrusionJournalRequireLock(lock); err != nil {
		return plan, nil, err
	}
	previous, raw, err := s.intrusionBackendPlanRead(id)
	if err == nil {
		return previous, raw, nil
	} // Original evidence only, no re-sampling.
	if !errors.Is(err, os.ErrNotExist) {
		return plan, nil, err
	}
	if ctx.Err() != nil {
		return plan, nil, ctx.Err()
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return plan, nil, err
	}
	boot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || len(boot) > 64 || string(boot) != strings.TrimSpace(string(boot))+"\n" {
		return plan, nil, errors.New("原启动身份不能完整核对")
	}
	ob, err := s.observeIntrusionBackend(ctx)
	if err != nil {
		return plan, nil, err
	}
	plan = intrusionBackendPlan{Format: 1, ID: id, StartedAt: core.Now(), BootID: strings.TrimSpace(string(boot)), Observation: ob}
	plan, err = intrusionBackendPlanDerive(plan)
	if err != nil {
		return plan, nil, err
	}
	again, err := s.observeIntrusionBackend(ctx)
	if err != nil || !reflect.DeepEqual(ob, again) {
		return plan, nil, errors.New("原动作、计时、配置或SSH在准备期间改变，未保存混合观察")
	}
	nowBoot, err := os.ReadFile(s.systemPath("/proc/sys/kernel/random/boot_id"))
	if err != nil || !bytes.Equal(nowBoot, boot) {
		return plan, nil, errors.New("准备期间原启动身份改变")
	}
	if ctx.Err() != nil {
		return plan, nil, ctx.Err()
	}
	raw, err = s.intrusionBackendPlanStore(lock, plan)
	return plan, raw, err
}
