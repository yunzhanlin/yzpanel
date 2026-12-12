package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type PhpMyAdminHTTPSCandidate struct {
	SiteID    string `json:"site_id"`
	Domain    string `json:"domain"`
	Revision  int64  `json:"revision"`
	PanelOnly bool   `json:"panel_only"`
}

type PhpMyAdminHTTPSReport struct {
	PhpMyAdminHTTPSCandidate
	ProjectID  string `json:"project_id"`
	ObservedAt string `json:"observed_at"`
	ConfigSHA  string `json:"config_sha"`
}

func (c PhpMyAdminHTTPSCandidate) Matches(site Site) bool {
	return c.SiteID == site.ID && c.Domain == site.Domain && c.Revision == site.SettingsRevision && c.PanelOnly == (site.Settings.PhpMyAdminPanelProject != "")
}

func PhpMyAdminProxyPort(upstream string) (int, bool) {
	value, ok := strings.CutPrefix(upstream, "http://127.0.0.1:")
	if !ok {
		return 0, false
	}
	value = strings.TrimSuffix(value, "/")
	port, err := strconv.Atoi(value)
	return port, err == nil && port >= 1024 && port <= 65535 && strconv.Itoa(port) == value
}

func PhpMyAdminMatchesHTTPSProxy(site Site, port int) bool {
	return ValidID(site.ID) && ValidDomain(site.Domain) && site.Status == "running" &&
		site.PHPVersionID == "" && phpMyAdminProxySettingsMatch(site.Settings, port)
}

func phpMyAdminProxySettingsMatch(settings SiteSettings, port int) bool {
	settings = DefaultSiteSettings(settings)
	upstream, ok := PhpMyAdminProxyPort(settings.ProxyURL)
	return ok && upstream == port && settings.Mode == "proxy" && settings.WebServer == "nginx" &&
		settings.PublicIngress && settings.TLS != nil && settings.TLS.Redirect && ValidID(settings.TLS.CertificateID) &&
		settings.ProxyPreserveHost && settings.LoadBalanceDomain == "" && !settings.AnalyticsInjectHTML
}

func distinctPhpMyAdminHTTPSDomain(site Site, domain, requestHost string) bool {
	requestOrigin := url.URL{Host: requestHost}
	for _, host := range []string{domain, strings.ToLower(requestOrigin.Hostname())} {
		if site.Domain == host || slices.Contains(site.Settings.Domains, host) {
			return false
		}
	}
	return true
}

func (a *Server) phpMyAdminHTTPSCandidates(project string, port int, user identity, requestHost string) []PhpMyAdminHTTPSCandidate {
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		return nil
	}
	panel, err := a.Store.PanelAccess()
	if err != nil {
		return nil
	}
	sites, err := a.Store.Sites()
	if err != nil {
		return nil
	}
	list := make([]PhpMyAdminHTTPSCandidate, 0)
	for _, site := range sites {
		if distinctPhpMyAdminHTTPSDomain(site, panel.Domain, requestHost) && PhpMyAdminMatchesHTTPSProxy(site, port) &&
			(site.Settings.PhpMyAdminPanelProject == "" || site.Settings.PhpMyAdminPanelProject == project) {
			list = append(list, PhpMyAdminHTTPSCandidate{SiteID: site.ID, Domain: site.Domain,
				Revision: site.SettingsRevision, PanelOnly: site.Settings.PhpMyAdminPanelProject == project})
		}
		if len(list) == 32 {
			break
		}
	}
	return list
}

func keepPhpMyAdminPanelPortal(w http.ResponseWriter, site Site, next *SiteSettings) bool {
	previous := site.Settings.PhpMyAdminPanelProject
	if next.PhpMyAdminPanelProject != "" && next.PhpMyAdminPanelProject != previous ||
		previous != "" && next.ProxyURL != site.Settings.ProxyURL {
		fail(w, http.StatusConflict, "请在 phpMyAdmin 访问设置中变更面板授权入口")
		return false
	}
	next.PhpMyAdminPanelProject = previous
	return true
}

func (a *Server) verifiedPhpMyAdminHTTPS(w http.ResponseWriter, r *http.Request, user identity) (Site, PhpMyAdminHTTPSReport, UserAccess, bool) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "HTTPS 入口核对仅完整主机管理员可操作")
		return Site{}, PhpMyAdminHTTPSReport{}, UserAccess{}, false
	}
	project, siteID := r.PathValue("id"), r.PathValue("site")
	if !ValidID(project) || !ValidID(siteID) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "项目或网站标识无效")
		return Site{}, PhpMyAdminHTTPSReport{}, UserAccess{}, false
	}
	site, err := a.Store.Site(siteID)
	panel, panelErr := a.Store.PanelAccess()
	if err != nil || panelErr != nil || !distinctPhpMyAdminHTTPSDomain(site, panel.Domain, r.Host) ||
		site.Settings.PhpMyAdminPanelProject != "" && site.Settings.PhpMyAdminPanelProject != project {
		fail(w, http.StatusConflict, "需要当前面板域名之外的独立 HTTPS 代理站点")
		return Site{}, PhpMyAdminHTTPSReport{}, UserAccess{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 26*time.Second)
	defer cancel()
	var out PhpMyAdminHTTPSReport
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodPost, "/v1/docker/projects/"+project+"/phpmyadmin-https", site, &out) != nil ||
		out.ProjectID != project || !out.Matches(site) || !validLowerSHA256(out.ConfigSHA) {
		fail(w, http.StatusConflict, "无法核对 HTTPS 反代和当前 phpMyAdmin 登录页")
		return Site{}, PhpMyAdminHTTPSReport{}, UserAccess{}, false
	}
	nowSite, siteErr := a.Store.Site(siteID)
	nowPanel, panelErr := a.Store.PanelAccess()
	nowAccess, accessErr := a.Store.UserAccess(user.ID)
	_, timeErr := time.Parse(time.RFC3339Nano, out.ObservedAt)
	if siteErr != nil || panelErr != nil || accessErr != nil || timeErr != nil || nowSite.Status != "running" ||
		!out.Matches(nowSite) || nowPanel.Revision != panel.Revision || nowAccess.Revision != access.Revision {
		fail(w, http.StatusConflict, "HTTPS 入口或查看权限已变化，请刷新")
		return Site{}, PhpMyAdminHTTPSReport{}, UserAccess{}, false
	}
	return nowSite, out, nowAccess, true
}

func (a *Server) verifyPhpMyAdminHTTPS(w http.ResponseWriter, r *http.Request, user identity) {
	_, out, _, ok := a.verifiedPhpMyAdminHTTPS(w, r, user)
	if ok {
		send(w, http.StatusOK, out)
	}
}

func (a *Server) setPhpMyAdminHTTPSPolicy(w http.ResponseWriter, r *http.Request, user identity) {
	var in struct {
		ExpectedRevision int64 `json:"expected_revision"`
		PanelOnly        *bool `json:"panel_only"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.PanelOnly == nil {
		fail(w, http.StatusBadRequest, "请选择 HTTPS 入口的访问方式")
		return
	}
	site, current, _, ok := a.verifiedPhpMyAdminHTTPS(w, r, user)
	if !ok {
		return
	}
	if current.Revision != in.ExpectedRevision || len(site.Settings.Domains) != 0 {
		fail(w, http.StatusConflict, "请使用当前设置下只有一个域名的专用反代站点")
		return
	}
	port, valid := PhpMyAdminProxyPort(site.Settings.ProxyURL)
	if !valid {
		fail(w, http.StatusConflict, "原 phpMyAdmin 端口无法核对")
		return
	}
	next := site.Settings
	next.ProxyURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	next.PhpMyAdminPanelProject = ""
	if *in.PanelOnly {
		next.PhpMyAdminPanelProject = current.ProjectID
	}
	job, err := a.Store.queueSiteSettingsCandidate(site.ID, next, current.Revision, current.ConfigSHA, "",
		r.Header.Get("Idempotency-Key"), user.Username, "", nil, current.ProjectID, nil)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	send(w, http.StatusAccepted, map[string]string{"job_id": job})
}

func (a *Server) launchPhpMyAdminHTTPS(w http.ResponseWriter, r *http.Request, user identity) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	site, verified, access, ok := a.verifiedPhpMyAdminHTTPS(w, r, user)
	if !ok {
		return
	}
	if !verified.PanelOnly {
		fail(w, http.StatusConflict, "请先启用面板授权访问")
		return
	}
	cookie, _, err := a.sessionCookie(r)
	if err != nil {
		fail(w, http.StatusUnauthorized, "当前面板会话无法核对")
		return
	}
	principal := phpMyAdminPrincipal{
		User: user.ID, PanelSession: Hash(cookie.Value), Site: site.ID, Project: verified.ProjectID, Domain: site.Domain,
		AccessRevision: access.Revision, SiteRevision: site.SettingsRevision,
	}
	if err := a.Store.Audit(user.Username, "phpmyadmin.portal.launch", site.ID, verified.ProjectID); err != nil {
		fail(w, http.StatusServiceUnavailable, "无法保存入口授权记录")
		return
	}
	ticket, ok := a.phpMyAdminPortal.issue(principal, time.Now())
	if !ok {
		fail(w, http.StatusTooManyRequests, "入口授权繁忙，请稍后重试")
		return
	}
	send(w, http.StatusOK, map[string]string{"launch_url": "https://" + site.Domain + PhpMyAdminPortalPath + "launch#" + ticket})
}
