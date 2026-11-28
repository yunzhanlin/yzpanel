//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func (s *Service) siteArchiveRestorePreviewRoute(m *http.ServeMux) {
	m.HandleFunc("GET /v1/sites/{id}/archive-restore-plan", func(w http.ResponseWriter, r *http.Request) {
		if !core.ValidID(r.PathValue("id")) || r.URL.RawQuery != "" {
			respond(w, 400, map[string]string{"error": "恢复预览身份无效"})
			return
		}
		out, e := s.siteArchiveRestorePlan(r.Context(), r.PathValue("id"))
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, out)
	})
}

func (s *Service) archiveRestoreRuntimeFiles(site core.Site) error {
	if site.PHPVersionID == "" {
		return nil
	}
	r, ok := runtimecatalog.Find(site.PHPVersionID)
	if !ok || r.Family != "php" {
		return errors.New("原 PHP 精确版本不在已审核目录中")
	}
	// Inspect files only. Do not run PHP, create lock files, install extensions,
	// or turn a directory's mere presence into an installation receipt.
	prefix := filepath.Join(s.Config.SystemRoot, r.Prefix())
	if e := ownedRuntimePath(prefix, true); e != nil {
		return e
	}
	path := filepath.Join(prefix, ".panel-runtime.json")
	if e := ownedRuntimePath(path, false); e != nil {
		return e
	}
	b, e := workerSnapshotBytes(path, false)
	if e != nil {
		return e
	}
	if len(b.Data) > 65536 {
		return errors.New("原 PHP 安装清单超限")
	}
	var m RuntimeManifest
	if e = json.Unmarshal(b.Data, &m); e != nil {
		return errors.New("原 PHP 安装清单无法读取")
	}
	if m.Release != r || m.Architecture != runtime.GOARCH {
		return errors.New("原 PHP 安装清单版本或架构不一致")
	}
	for _, p := range []string{r.CLI(), r.FPM()} {
		p = filepath.Join(s.Config.SystemRoot, p)
		if e = ownedRuntimePath(p, false); e != nil {
			return e
		}
		st, e := os.Stat(p)
		if e != nil {
			return e
		}
		if st.Mode().Perm()&0111 == 0 {
			return errors.New("原 PHP 程序没有执行权限")
		}
	}
	if site.Settings.PHP != nil {
		for _, id := range site.Settings.PHP.Extensions {
			ext, found := runtimecatalog.FindExtension(id)
			if !found {
				return errors.New("原 PHP 扩展不在已审核目录中")
			}
			for _, dir := range []string{"/opt/panel/php-extensions", filepath.Join("/opt/panel/php-extensions", r.ID), filepath.Dir(ext.Prefix(r)), ext.Prefix(r)} {
				if e = ownedRuntimePath(filepath.Join(s.Config.SystemRoot, dir), true); e != nil {
					return e
				}
			}
			path := filepath.Join(s.Config.SystemRoot, ext.Prefix(r), ".panel-extension.json")
			if e = ownedRuntimePath(path, false); e != nil {
				return e
			}
			data, e := workerSnapshotBytes(path, false)
			if e != nil {
				return e
			}
			if len(data.Data) > 65536 {
				return errors.New("原 PHP 扩展清单超限")
			}
			var m ExtensionManifest
			if json.Unmarshal(data.Data, &m) != nil || m.PHPRelease != r || m.Extension != ext || m.ABI.Version != r.Version || m.ABI.Architecture != runtime.GOARCH {
				return errors.New("原 PHP 扩展安装清单不匹配")
			}
			module := filepath.Join(s.Config.SystemRoot, ext.Prefix(r), ext.Name+".so")
			sum, e := extensionModuleSHA(module)
			if e != nil {
				return e
			}
			if sum != m.ModuleSHA {
				return errors.New("原 PHP 扩展模块摘要不匹配")
			}
			if e = verifyModuleELF(module, runtime.GOARCH); e != nil {
				return e
			}
		}
	}
	return nil
}

func (s *Service) siteArchiveRestorePlan(ctx context.Context, id string) (core.SiteArchiveRestorePlan, error) {
	out := core.SiteArchiveRestorePlan{Checks: []core.ArchiveRestoreCheck{}}
	if !core.ValidID(id) {
		return out, errors.New("恢复预览身份无效")
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	sources, e := s.trustedSiteArchiveSources()
	if e != nil {
		return out, e
	}
	source, found := sources[id]
	if !found {
		return out, errors.New("未找到对应的可信恢复资料；不能自动恢复")
	}
	v := source.record
	out.Support = v.Request.Site.Settings.WebServer == "nginx" || v.Request.Site.Settings.WebServer == "apache"
	if v.Apache != nil {
		out.ApacheReleaseID = v.Apache.ReleaseID
	}
	out.Site, out.Evidence, out.PoolActive, out.PoolEnabled = v.Request.Site, archiveEvidence(source), v.PoolActive, v.PoolEnabled
	add := func(key string, e error) {
		c := core.ArchiveRestoreCheck{Key: key, State: "pass", Detail: "已核对"}
		if e != nil {
			c.State, c.Detail = "blocked", e.Error()
		}
		out.Checks = append(out.Checks, c)
	}
	tr := &siteArchiveTransition{s: s, record: v}
	files := tr.verifyFiles(true)
	if files == nil {
		files = tr.checkBinding(true)
	}
	if files == nil && exists(tr.binding()) {
		files = errors.New("归档后仍存在生效 PHP 绑定")
	}
	add("archive_files", files)
	var poolError error
	if v.Request.Site.PHPVersionID != "" {
		intent, e := s.poolIntent(ctx, v.Request.Site)
		poolError = e
		if poolError == nil && (intent.active || intent.enabled) {
			poolError = errors.New("已归档 PHP 池仍运行或开机启用")
		}
		if poolError == nil {
			poolError = s.poolStopped(ctx, v.Request.Site)
		}
	}
	add("archive_pool", poolError)
	if v.Request.Site.PHPVersionID == "" && poolError == nil {
		out.Checks[len(out.Checks)-1].Detail = "静态网站，无需恢复 PHP 池"
	}
	out.Evidence.Checked = files == nil && poolError == nil
	add("managed_domains", s.archiveRestoreManagedDomains(v.Request.Site))
	runtimeError := errors.Join(s.archiveRestoreRuntimeFiles(v.Request.Site), s.archiveRestoreApacheRuntimeFiles(v.Request.Site, out.ApacheReleaseID))
	add("runtime_files", runtimeError)
	if v.Request.Site.PHPVersionID == "" && runtimeError == nil && v.Apache == nil {
		out.Checks[len(out.Checks)-1].Detail = "静态网站，无需安装 PHP 与扩展"
	}
	var certificateError error
	if v.Request.Site.Settings.TLS != nil {
		cert, e := (certificateFS{root: filepath.Join(s.Config.SystemRoot, certificateRoot)}).load(v.Request.Site.Settings.TLS.CertificateID)
		certificateError = e
		if e == nil {
			certificateError = cert.ValidateDomains(v.Request.Site.Domain, v.Request.Site.Settings.Domains, time.Now())
		}
		if certificateError == nil {
			out.CertificateID, out.CertificateSHA = cert.ID, cert.ChainSHA
		}
	}
	add("certificate_files", certificateError)
	if v.Request.Site.Settings.TLS == nil {
		out.Checks[len(out.Checks)-1].Detail = "原网站未配置 HTTPS，无需恢复证书"
	}
	add("shared_operations", s.sharedSiteOperationsGuard())
	if e = ctx.Err(); e != nil {
		return core.SiteArchiveRestorePlan{}, e
	}
	return out, nil
}
