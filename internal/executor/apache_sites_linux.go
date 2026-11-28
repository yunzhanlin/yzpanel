//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"strings"
)

func apacheRelease() (runtimecatalog.Release, error) {
	r, ok := runtimecatalog.Find("apache-2.4.68")
	if !ok {
		return runtimecatalog.Release{}, errors.New("Apache 运行时目录缺少 2.4.68")
	}
	if e := ordinary(r.CLI(), false); e != nil {
		return runtimecatalog.Release{}, errors.New("请先安装 Apache 2.4.68")
	}
	return r, nil
}

func renderApacheSites(sites []core.Site, sitesDir string) (string, int, error) {
	r, e := apacheRelease()
	if e != nil {
		for _, site := range sites {
			if site.Status != "stopped" && core.DefaultSiteSettings(site.Settings).WebServer == "apache" {
				return "", 0, e
			}
		}
		return "", 0, nil
	}
	return renderApacheSitesForRelease(r, sites, sitesDir)
}

func (s *Service) applyApacheSites(ctx context.Context, sites []core.Site, add func(string)) (func() error, error) {
	content, count, e := renderApacheSites(sites, s.Config.SitesDir)
	if e != nil {
		return nil, e
	}
	old, readErr := os.ReadFile(s.Config.ApacheSiteConfig)
	hadOld := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	wasActive := false
	if output, er := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-apache"); er == nil && strings.TrimSpace(output) == "active" {
		wasActive = true
	}
	wasEnabled := false
	if output, er := s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "panel-apache"); er == nil && strings.TrimSpace(output) == "enabled" {
		wasEnabled = true
	}
	rollback := func() error {
		var restoreErr error
		if hadOld {
			restoreErr = errors.Join(restoreErr, atomicWrite(s.Config.ApacheSiteConfig, old, 0644))
		} else {
			if er := os.Remove(s.Config.ApacheSiteConfig); er != nil && !errors.Is(er, os.ErrNotExist) {
				restoreErr = errors.Join(restoreErr, er)
			}
		}
		if wasEnabled {
			_, e = s.Config.Run(context.Background(), "/usr/bin/systemctl", "enable", "panel-apache")
		} else {
			_, e = s.Config.Run(context.Background(), "/usr/bin/systemctl", "disable", "panel-apache")
		}
		restoreErr = errors.Join(restoreErr, e)
		if wasActive {
			_, e = s.Config.Run(context.Background(), "/usr/bin/systemctl", "restart", "panel-apache")
		} else {
			_, e = s.Config.Run(context.Background(), "/usr/bin/systemctl", "stop", "panel-apache")
		}
		return errors.Join(restoreErr, e)
	}
	if count == 0 {
		if wasActive || wasEnabled {
			if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", "panel-apache"); e != nil {
				return nil, e
			}
			add("当前没有 Apache 网站，停止共享 Apache 服务并取消开机启动")
		}
		return rollback, nil
	}
	if e = os.MkdirAll(filepath.Dir(s.Config.ApacheSiteConfig), 0755); e != nil {
		return nil, e
	}
	if e = os.MkdirAll("/var/log/apache2", 0755); e != nil {
		return nil, e
	}
	if e = atomicWrite(s.Config.ApacheSiteConfig, []byte(content), 0644); e != nil {
		return nil, e
	}
	r, _ := apacheRelease()
	if _, e = s.Config.Run(ctx, r.CLI(), "-t", "-f", s.Config.ApacheSiteConfig); e != nil {
		if restoreErr := rollback(); restoreErr != nil {
			return nil, fmt.Errorf("Apache 配置校验失败且恢复失败: %v / %w", restoreErr, e)
		}
		return nil, fmt.Errorf("Apache 配置校验失败: %w", e)
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "panel-apache"); e != nil {
		if restoreErr := rollback(); restoreErr != nil {
			return nil, fmt.Errorf("Apache 服务开机启动配置失败且恢复失败: %v / %w", restoreErr, e)
		}
		return nil, fmt.Errorf("Apache 服务开机启动配置失败: %w", e)
	}
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", "panel-apache"); e != nil {
		if restoreErr := rollback(); restoreErr != nil {
			return nil, fmt.Errorf("Apache 服务启动失败且恢复失败: %v / %w", restoreErr, e)
		}
		return nil, fmt.Errorf("Apache 服务启动失败: %w", e)
	}
	add(fmt.Sprintf("生成并启动 Apache 2.4.68，共承载 %d 个网站", count))
	return rollback, nil
}
