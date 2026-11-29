//go:build linux

package executor

import (
 "fmt"
	"context"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
)

func (s *Service) siteArchiveRoutes(m *http.ServeMux) {
	s.siteArchiveInventoryRoute(m)
	s.siteArchiveRestorePreviewRoute(m)
	m.HandleFunc("GET /v1/sites/{id}/archive-check", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !core.ValidID(id) || len(r.URL.Query()) != 0 {
			respond(w, 400, map[string]string{"error": "网站归档预检标识或参数无效"})
			return
		}
		if err := s.integrityKernelReference(id); err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		finish, err := s.lockWAFSiteMutation()
		if err == nil {
			defer finish()
			err = s.wafSiteArchiveReference(id)
		}
		if err == nil {
			err = s.nfsSiteArchiveReference(id)
		}
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, map[string]any{"site_id": id, "waf_reference_clear": true, "no_site_files_changed": true})
	})
	m.HandleFunc("POST /v1/sites/{id}/archive", func(w http.ResponseWriter, r *http.Request) {
		var in core.SiteArchiveRequest
		if !readJSON(w, r, &in) {
			return
		}
		if in.Site.ID != r.PathValue("id") {
			respond(w, 400, map[string]string{"error": "归档网站身份不匹配"})
			return
		}
		if in.Site.PHPVersionID != "" || in.Site.Settings.WebServer == "apache" {
			respond(w, 409, map[string]string{"error": "PHP 或 Apache 网站归档必须通过持久网站任务提交"})
			return
		}
		result, e := s.ArchiveSite(r.Context(), in)
		if e != nil {
			respond(w, 409, map[string]any{"error": e.Error(), "steps": result.Steps, "restored": result.Restored, "status": result.Status})
			return
		}
		respond(w, 200, result)
	})
}
func (s *Service) ArchiveSite(ctx context.Context, in core.SiteArchiveRequest) (core.ApplyResult, error) {
	result := core.ApplyResult{Status: in.Site.Status, Restored: true, Steps: []core.Step{}}
	if e := s.siteApplyGuard(in.Site.ID, in.AttemptID); e != nil {
		return result, e
	}
	guard := func() error {
		if e := s.panelAccessPendingGuard(); e != nil {
			return e
		}
		if e := s.sharedSiteOperationsGuardExcept(in.AttemptID); e != nil {
			return e
		}
		return s.nginxPendingGuard()
	}
	unlock, e := s.lockWebMutationGuard(ctx, true, guard)
	if e != nil {
		return result, e
	}
	defer unlock()
	finishWAF, e := s.lockWAFSiteMutation()
	if e != nil {
		return result, e
	}
	defer finishWAF()
	if e = s.wafSiteArchiveReference(in.Site.ID); e != nil {
		return result, e
	}
	use, e := s.lockRuntimeUse()
	if e != nil {
		return result, e
	}
	defer use()
	files := s.lockSiteWorkerFiles(in.Site.ID)
	defer files()
	if e = ctx.Err(); e != nil {
		return result, e
	}
	if err := s.integrityKernelReference(in.Site.ID); err != nil {
		return result, err
	}
	if err := s.nfsSiteArchiveReference(in.Site.ID); err != nil {
		return result, err
	}
	if !core.ValidID(in.Site.ID) || !core.ValidID(in.JobID) || !core.ValidDomain(in.Site.Domain) || in.Site.Settings.WebServer != "nginx" && in.Site.Settings.WebServer != "apache" || in.Site.Settings.WebServer == "nginx" && len(in.Sites) != 0 || in.Site.Settings.WebServer == "apache" && (!core.ValidID(in.AttemptID) || len(in.Sites) == 0) {
		return result, errors.New("归档站点身份或类型无效")
	}
	if in.Site.PHPVersionID != "" && (!validPoolSite(in.Site) || in.AttemptID == "") {
		return result, errors.New("PHP 网站归档需要有效池和持久操作身份")
	}
	if s.Config.SitesDir == "/srv/panel/sites" {
		workers, e := phpWorkerRecords()
		if e != nil {
			return result, e
		}
		for _, worker := range workers {
			if worker.SiteID == in.Site.ID {
				return result, errors.New("请先删除该网站的 PHP 进程配置，再归档网站")
			}
		}
	}
	for _, dir := range []string{s.Config.SitesDir, s.Config.ConfDir, s.Config.StateDir} {
		if e = ordinary(dir, true); e != nil {
			return result, e
		}
	}
	request := core.ApplyRequest{Operation: "archive", AttemptID: in.AttemptID, JobID: in.JobID, Site: in.Site, Sites: in.Sites, Enabled: in.Site.Status != "stopped"}
	if request.AttemptID == "" {
		request.AttemptID = core.Hash("site-archive:" + in.JobID)[:32]
	}
	if !core.ValidID(request.AttemptID) {
		return result, errors.New("归档持久操作身份无效")
	}
	t, e := s.siteArchiveTransaction(request)
	if e != nil {
		return result, e
	}
	if t != nil {
		return t.recover(ctx)
	}
	t, e = s.prepareSiteArchive(ctx, request)
	if e != nil {
		return result, e
	}
	return t.publish(ctx)
}
func exists(path string) bool { _, e := os.Lstat(path); return e == nil }
func (t *siteArchiveTransition) publish(ctx context.Context) (core.ApplyResult, error) {
	result := core.ApplyResult{Steps: []core.Step{}}
	add := func(message string) {
		result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
	}
	fail := func(cause error) (core.ApplyResult, error) {
		if re := t.restore(context.Background()); re != nil {
			result.Status = "needs_attention"
			return result, errors.Join(cause, re)
		}
		result.Restored = true
		result.Status = t.previousStatus()
		add("归档失败，已核对恢复原目录、配置、PHP 绑定和运行状态")
		return result, cause
	}
	if e := t.phase("publishing"); e != nil {
		return fail(e)
	}
	site := t.record.Request.Site
	retirePool := func() error {
		if site.PHPVersionID == "" {
			return nil
		}
		if e := t.s.retirePHPPool(ctx, site); e != nil {
			return e
		}
		add("PHP 池已停止，控制组无剩余进程，开机启动已禁用")
		return nil
	}
	if t.record.Apache == nil {
		if e := retirePool(); e != nil {
			return fail(e)
		}
	}
	if e := t.checkFiles(); e != nil {
		return fail(e)
	}
	if e := archiveRename(t.config(), t.archivedConfig()); e != nil {
		return fail(e)
	}
	add("已从 Nginx 生效目录移出网站配置")
	if e := t.reload(ctx); e != nil {
		return fail(e)
	}
	if t.record.Apache != nil {
		if e := t.publishApacheSnapshot(ctx); e != nil {
			return fail(e)
		}
		add("已核对移除 Apache 虚拟站并保留共享服务原意图；最后活动站归档时停止并禁用共享服务")
		if e := retirePool(); e != nil {
			return fail(e)
		}
	}
	if e := archiveRename(t.directory(), t.archivedDirectory()); e != nil {
		return fail(e)
	}
	if t.record.Binding.Exists {
		if e := t.checkBinding(false); e != nil {
			return fail(e)
		}
		if e := os.Remove(t.binding()); e != nil {
			return fail(e)
		}
		if e := archiveSyncDir(filepath.Dir(t.binding())); e != nil {
			return fail(e)
		}
	}
	if e := t.verifyFiles(true); e != nil {
		return fail(e)
	}
	if e := t.verifyApacheTarget(ctx); e != nil {
		return fail(e)
	}
	if site.PHPVersionID != "" {
		if e := t.s.poolStopped(ctx, site); e != nil {
			return fail(e)
		}
	}
	result.Status = "archived"
	add("网站目录已保留在仅 root 可访问的归档区，正在保存长期恢复清单")
	t.record.Result = result
	if e := t.phase("retaining"); e != nil {
		return fail(e)
	}
	// From this point a durable manifest may exist. Keep the archived target
	// and pending guard on errors instead of compensating it back online.
	if e := t.retainManifest(); e != nil {
		result.Status = "needs_attention"
		return result, e
	}
	result = t.manifestRetainedResult()
	if e := t.phase("committed"); e != nil {
		result.Status = "needs_attention"
		return result, e
	}
	return result, nil
}


// Called with s.mu held in both advisory preflight and the actual archive.
// A missing installation is distinct from an unreadable or invalid receipt.
// This read-only check creates no NFS lock, config, report or recovery record.
func (s *Service) nfsSiteArchiveReference(siteID string) error {
	if _, err := s.moduleInstalledRecord("nfs-manager"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("NFS 安装记录无法核对，未归档网站: %w", err)
	}
	v, err := s.nfsServerConfig()
	if err != nil {
		return fmt.Errorf("NFS 导出清单无法核对，未归档网站: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(s.moduleDir("nfs-manager"), "pending-server.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("NFS 有待恢复或无法核对的导出清单，请先恢复再归档网站")
	}
	for _, export := range v.Exports {
		if export.SiteID == siteID {
			return errors.New("网站仍被 NFS 导出引用，先移除共享导出再归档；网站文件不会删除")
		}
	}
	return nil
}
