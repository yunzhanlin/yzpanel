//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type plannedSiteLog struct {
	name, target string
	info         os.FileInfo
}

func acquireRuntimeBuildLock(ctx context.Context, file *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Service) loadBalancePendingPath() string {
	return filepath.Join(s.moduleDir("load-balance"), "transactions", "pending.json")
}

func (s *Service) analyticsHTMLTransactionService() *Service {
	return &Service{Config: s.Config, fileTransactionApplication: "analytics-html"}
}

func (s *Service) analyticsHTMLConfigurationPaths() []string {
	return []string{s.Config.NginxConf, s.systemPath("/etc/panel/analytics-html/health.conf"), s.systemPath("/etc/panel/analytics-html/active.json")}
}

func (s *Service) analyticsHTMLStableBackup(path string) (fileBackup, error) {
	b := fileBackup{path: path, mode: 0644}
	if !s.wafChangePathAllowed(path) {
		return b, errors.New("HTML 恢复路径不在固定三个文件内")
	}
	if err := s.wafOwnedDirectory(filepath.Dir(path), false); err != nil {
		return b, err
	}
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if err := ownedRuntimePath(path, false); err != nil {
		return b, err
	}
	owner, err := fileOwnerForInfo(before)
	if err != nil {
		return b, err
	}
	data, err := apacheWAFReadStableFile(path, 1<<20)
	if err != nil {
		return b, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return b, err
	}
	nextOwner, err := fileOwnerForInfo(after)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || *owner != *nextOwner || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return b, errors.New("HTML 配置在备份期间被外部修改")
	}
	b.data, b.existed, b.mode, b.owner = data, true, before.Mode().Perm(), owner
	return b, nil
}

func (s *Service) apacheWAFConfigurationPaths() []string {
	dir := s.moduleDir("apache-waf")
	return []string{s.Config.ApacheSiteConfig, filepath.Join(dir, "rules.conf"), filepath.Join(dir, "installed.json")}
}

func (s *Service) apacheWAFStableBackup(path string) (fileBackup, error) {
	b := fileBackup{path: path, mode: 0644}
	if !s.wafChangePathAllowed(path) {
		return b, errors.New("Apache 恢复路径不在固定三个文件内")
	}
	if err := s.wafOwnedDirectory(filepath.Dir(path), false); err != nil {
		return b, err
	}
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if err = ownedRuntimePath(path, false); err != nil {
		return b, err
	}
	owner, err := fileOwnerForInfo(before)
	if err != nil {
		return b, err
	}
	// Both ordinary config and manifest are bounded before and during reading.
	limit := int64(1 << 20)
	if path == s.Config.ApacheSiteConfig {
		limit = 2 << 20
	}
	if path == filepath.Join(s.moduleDir("apache-waf"), "installed.json") {
		limit = 512 << 10
	}
	data, err := apacheWAFReadStableFile(path, limit)
	if err != nil {
		return b, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return b, err
	}
	afterOwner, err := fileOwnerForInfo(after)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || *owner != *afterOwner || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return b, errors.New("Apache 配置在备份期间被外部修改")
	}
	b.data, b.existed, b.mode, b.owner = data, true, before.Mode().Perm(), owner
	return b, nil
}

func apacheWAFReadStableFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, errors.New("Apache 受管文件类型或大小异常")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("Apache 受管文件读取失败或超过上限")
	}
	after, err := f.Stat()
	if err != nil || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("Apache 受管文件在核验期间发生变化")
	}
	current, err := os.Lstat(path)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, current) {
		return nil, errors.New("Apache 受管文件路径在核验期间被替换")
	}
	return data, nil
}

func appDependencyService(id string) *Service {
	if id == "nginx-waf" || id == "website-analytics" {
		return nativeWAFService()
	}
	return New(Config{})
}
