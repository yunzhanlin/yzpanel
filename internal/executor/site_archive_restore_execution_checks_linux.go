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
	"reflect"
	"strings"
)

func archiveRestoreDomainConflict(text string, site core.Site) error {
	names, err := archiveServerNames(text)
	if err != nil {
		return err
	}
	for _, name := range names {
		name = strings.ToLower(name)
		if strings.HasPrefix(name, "~") || strings.Contains(name, "$") {
			return errors.New("生效 Nginx 配置含动态或正则域名，需先核对")
		}
		for _, domain := range append([]string{site.Domain}, site.Settings.Domains...) {
			if name == domain || strings.HasPrefix(name, "*.") && strings.HasSuffix(domain, name[1:]) || strings.HasSuffix(name, ".*") && strings.HasPrefix(domain, strings.TrimSuffix(name, "*")) || strings.HasPrefix(name, ".") && (domain == name[1:] || strings.HasSuffix(domain, name)) {
				return fmt.Errorf("域名 %s 已出现在其他生效 Nginx 配置中", domain)
			}
		}
	}
	return nil
}

// The dump is private and never returned to Core or the browser. Check every
// included configuration, not only the panel-managed sites directory.
func (s *Service) archiveRestoreLoadedDomains(ctx context.Context, site core.Site, own bool) error {
	bin, err := s.nginxBinary()
	if err != nil {
		return err
	}
	dump, err := s.Config.Run(ctx, bin, "-T", "-c", s.Config.NginxConf)
	if err != nil {
		return errors.New("当前完整 Nginx 配置未通过加载核对")
	}
	if len(dump) > 2*1024*1024 {
		return errors.New("生效 Nginx 配置超限，需先核对")
	}
	const marker = "# configuration file "
	first := strings.Index(dump, marker)
	if first < 0 {
		return errors.New("未取得可核对的完整 Nginx 配置")
	}
	file, text := "", strings.Builder{}
	count, ownCount := 0, 0
	flush := func() error {
		if file == "" {
			return nil
		}
		count++
		if count > 1024 {
			return errors.New("生效配置数量超限")
		}
		if file == filepath.Join(s.Config.ConfDir, site.ID+".conf") {
			if !own {
				return errors.New("待恢复网站仍在生效配置中")
			}
			ownCount++
			if ownCount > 1 {
				return errors.New("恢复网站在生效配置中重复")
			}
			return nil
		}
		return archiveRestoreDomainConflict(text.String(), site)
	}
	for _, line := range strings.Split(dump[first:], "\n") {
		if strings.HasPrefix(line, "nginx: ") {
			continue
		}
		if strings.HasPrefix(line, marker) {
			if err = flush(); err != nil {
				return err
			}
			if !strings.HasSuffix(line, ":") {
				return errors.New("生效配置来源标记无效")
			}
			file = strings.TrimSuffix(strings.TrimPrefix(line, marker), ":")
			if !filepath.IsAbs(file) || filepath.Clean(file) != file {
				return errors.New("生效配置来源路径无法核对")
			}
			text.Reset()
		} else {
			text.WriteString(line)
			text.WriteByte('\n')
		}
	}
	if err = flush(); err != nil {
		return err
	}
	if own && ownCount != 1 {
		return errors.New("恢复配置未出现在实际 Nginx 加载清单中")
	}
	return nil
}

func (s *Service) archiveRestorePHPExecution(ctx context.Context, site core.Site) error {
	if site.PHPVersionID == "" {
		return nil
	}
	r, ok := runtimecatalog.Find(site.PHPVersionID)
	if !ok || r.Family != "php" {
		return errors.New("原 PHP 版本无效")
	}
	if _, err := readPHPABI(ctx, r); err != nil {
		return err
	}
	args, err := phpExtensionArgs(ctx, r, site.Settings.PHP)
	if err != nil {
		return err
	}
	config := filepath.Join(phpConfigRoot, poolID(site), "fpm.conf")
	if err = ownedRuntimePath(config, false); err != nil {
		return err
	}
	data, err := workerSnapshotBytes(config, false)
	if err != nil || string(data.Data) != phpPoolConfiguration(site, filepath.Join(s.Config.SitesDir, site.ID)) {
		return errors.Join(err, errors.New("原 PHP 池配置已发生外部变化"))
	}
	manifest := filepath.Join(phpConfigRoot, poolID(site), "pool.json")
	if _, err = os.Lstat(manifest); err == nil {
		if err = ownedRuntimePath(manifest, false); err != nil {
			return err
		}
		data, err = workerSnapshotBytes(manifest, false)
		if err != nil {
			return err
		}
		settings, err := decodePHPPoolManifest(poolID(site), data.Data)
		if err != nil || !reflect.DeepEqual(settings, site.Settings.PHP) {
			return errors.Join(err, errors.New("原 PHP 池清单与恢复设置不一致"))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if site.Settings.PHP != nil && len(site.Settings.PHP.Extensions) > 0 {
		return errors.New("原 PHP 扩展池清单丢失")
	}
	return s.archiveRestorePHPConfigTest(ctx, site, r.FPM(), args)
}

// The original pool's chdir intentionally does not exist while archived.
// Validate a private, non-running projection against the already proved archive
// paths. Keep the original pool configuration and its future live paths intact.
func (s *Service) archiveRestorePHPConfigTest(ctx context.Context, site core.Site, bin string, args []string) (err error) {
	dir := filepath.Join(s.Config.StateDir, "site-archive-php-preflight")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err = archivePrivateDirectory(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, site.ID+"-*.conf")
	if err != nil {
		return err
	}
	path := f.Name()
	id, err := archiveIdentity(path, false)
	defer f.Close()
	if err != nil {
		return err
	}
	defer func() {
		actual, e := archiveIdentity(path, false)
		if e != nil || actual != id {
			err = errors.Join(err, e, errors.New("PHP 恢复核对候选文件已变化，保留文件"))
			return
		}
		err = errors.Join(err, os.Remove(path), archiveSyncDir(dir))
	}()
	archived := filepath.Join(s.Config.SitesDir, ".archives", site.ID)
	if err = ordinary(filepath.Join(archived, "public"), true); err != nil {
		return err
	}
	config := phpPoolConfiguration(site, archived)
	if core.PHPSlowLogSeconds(site.Settings.PHP) > 0 {
		active := "slowlog = " + filepath.Join(phpSlowLogRoot, site.ID+".log") + "\n"
		config = strings.Replace(config, active, "slowlog = /dev/null\n", 1)
	}
	if _, err = f.WriteString(config); err != nil {
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	_, err = s.Config.Run(ctx, bin, append(append([]string{}, args...), "-t", "--fpm-config", path)...)
	return err
}
