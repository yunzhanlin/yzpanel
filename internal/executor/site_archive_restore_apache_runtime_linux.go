//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
)

func (s *Service) archiveRestoreApacheRuntimeFiles(site core.Site, releaseID string) error {
	if site.Settings.WebServer != "apache" {
		if releaseID != "" {
			return errors.New("非 Apache 网站不能附加 Apache 恢复意图")
		}
		return nil
	}
	r, ok := runtimecatalog.Find(releaseID)
	if !ok || r.Family != "apache" {
		return errors.New("原 Apache 精确版本不在审核目录")
	}
	prefix := filepath.Join(s.Config.SystemRoot, r.Prefix())
	if err := archiveOwnedDirectoryAncestors(prefix); err != nil {
		return err
	}
	if _, err := manifestDigest(prefix, r); err != nil {
		return err
	}
	cli := filepath.Join(s.Config.SystemRoot, r.CLI())
	if err := archiveOwnedDirectoryAncestors(filepath.Dir(cli)); err != nil {
		return err
	}
	if err := ownedRuntimePath(cli, false); err != nil {
		return err
	}
	st, err := os.Stat(cli)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0111 == 0 {
		return errors.New("原 Apache 程序没有执行权限")
	}
	return nil
}
