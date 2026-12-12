package core

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

func (a *Server) createPhpMyAdminHTTPSPortal(w http.ResponseWriter, r *http.Request, user identity) {
	w.Header().Set("Cache-Control", "no-store")
	access, err := a.Store.UserAccess(user.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "创建 phpMyAdmin 入口仅限完整主机管理员")
		return
	}
	project, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	if !ValidID(project) || !ValidID(key) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "入口项目或请求标识无效")
		return
	}
	var in struct {
		Domain        string `json:"domain"`
		CertificateID string `json:"certificate_id"`
		ExpectedPort  int    `json:"expected_port"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !ValidDomain(in.Domain) || !ValidID(in.CertificateID) || in.ExpectedPort < 1024 || in.ExpectedPort > 65535 {
		fail(w, http.StatusBadRequest, "请填写独立域名、可用证书及当前项目端口")
		return
	}

	name, slug := "phpMyAdmin "+in.Domain, "pma-"+project[:24]
	// Keep the generated site name within ValidateSite's existing limit.
	if len(name) > 60 {
		name = "phpMyAdmin HTTPS"
	}
	settings := SiteSettings{
		Mode: "proxy", WebServer: "nginx", PublicIngress: true, ProxyPreserveHost: true,
		ProxyURL:               fmt.Sprintf("http://127.0.0.1:%d", in.ExpectedPort),
		TLS:                    &SiteTLS{CertificateID: in.CertificateID, Redirect: true},
		PhpMyAdminPanelProject: project,
	}
	requested, err := prepareSiteCreation(name, slug, in.Domain, user.Username, "", &settings, project, in.ExpectedPort)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if job, err := observeSiteCreation(a.Store.DB, key, requested); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	} else if job != "" {
		send(w, http.StatusAccepted, map[string]string{"job_id": job})
		return
	}
	panel, err := a.Store.PanelAccess()
	if err != nil || !distinctPhpMyAdminHTTPSDomain(Site{Domain: in.Domain}, panel.Domain, r.Host) {
		fail(w, http.StatusConflict, "请选择当前面板域名之外的独立域名")
		return
	}
	if err := a.Store.validateSiteCertificate(in.Domain, settings); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 26*time.Second)
	defer cancel()
	var app PhpMyAdminAccessReport
	if a.Executor == nil || a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects/"+project+"/phpmyadmin-access", nil, &app) != nil ||
		app.ProjectID != project || !MatchesPanelPhpMyAdminImage(app.TemplateID, app.Image) ||
		!validComposeHTTPListener(app.Listener) || app.Listener.TLS != nil || app.Listener.Port != in.ExpectedPort ||
		app.Listener.HTTPStatus < 200 || app.Listener.HTTPStatus >= 400 {
		fail(w, http.StatusConflict, "phpMyAdmin 实际服务或回环端口无法核对")
		return
	}
	if _, err := time.Parse(time.RFC3339Nano, app.ObservedAt); err != nil {
		fail(w, http.StatusConflict, "phpMyAdmin 服务检查时间无法核对")
		return
	}
	if err := a.checkWAFWebCreation(ctx); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	current, err := a.Store.UserAccess(user.ID)
	activePanel, panelErr := a.Store.PanelAccess()
	if err != nil || current.Revision != access.Revision || panelErr != nil || activePanel.Revision != panel.Revision {
		fail(w, http.StatusConflict, "面板权限或访问域名已变化，请刷新后重试")
		return
	}
	job, err := a.Store.createSiteAtDomain(name, slug, in.Domain, key, user.Username, "", &settings, project, in.ExpectedPort)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	send(w, http.StatusAccepted, map[string]string{"job_id": job})
}
