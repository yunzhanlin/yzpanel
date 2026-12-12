package core

import (
	"context"
	"net/http"
	"time"
)

type PhpMyAdminPortalRuntime struct {
	ProjectID  string `json:"project_id"`
	Name       string `json:"name"`
	TemplateID string `json:"template_id"`
	Port       int    `json:"port"`
	PHPVersion string `json:"php_version"`
}

func (p PhpMyAdminPortalRuntime) Valid() bool {
	return ValidID(p.ProjectID) && len(p.Name) > 0 && len(p.Name) <= 256 &&
		IsPhpMyAdminTemplate(p.TemplateID) && p.Port >= 1024 && p.Port <= 65535 &&
		phpMyAdminRuntimeVersion.MatchString(p.PHPVersion)
}

type PhpMyAdminPortalRuntimeRequest struct {
	Site        Site   `json:"site"`
	NextProject string `json:"next_project,omitempty"`
}

func (a *Server) phpMyAdminPortalRuntimes(w http.ResponseWriter, r *http.Request, user identity) {
	site, proof, _, ok := a.verifiedPhpMyAdminHTTPS(w, r, user)
	if !ok {
		return
	}
	if !proof.PanelOnly || len(site.Settings.Domains) != 0 {
		fail(w, http.StatusConflict, "先启用专用入口的面板授权")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 26*time.Second)
	defer cancel()
	var result []PhpMyAdminPortalRuntime
	if a.Executor.Call(ctx, http.MethodPost, "/v1/docker/projects/"+proof.ProjectID+"/phpmyadmin-portal-runtimes",
		PhpMyAdminPortalRuntimeRequest{Site: site}, &result) != nil || len(result) > 8 {
		fail(w, http.StatusConflict, "暂时无法核对可选运行环境")
		return
	}
	choices := make([]PhpMyAdminPortalRuntime, 0, len(result))
	for _, item := range result {
		if !item.Valid() || item.ProjectID == proof.ProjectID {
			fail(w, http.StatusBadGateway, "候选运行环境回执无效")
			return
		}
		bound, err := a.Store.ProjectSiteReference(item.ProjectID)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, "无法核对候选项目的入口绑定")
			return
		}
		if bound == "" {
			choices = append(choices, item)
		}
	}
	send(w, http.StatusOK, choices)
}

func (a *Server) movePhpMyAdminPortal(w http.ResponseWriter, r *http.Request, user identity) {
	var in struct {
		ExpectedRevision int64  `json:"expected_revision"`
		NextProject      string `json:"next_project"`
	}
	if !decode(w, r, &in) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !ValidID(in.NextProject) || !ValidID(key) || in.NextProject == r.PathValue("id") || r.URL.ForceQuery {
		fail(w, http.StatusBadRequest, "选择不同的目标项目并提供有效请求标识")
		return
	}
	site, proof, access, ok := a.verifiedPhpMyAdminHTTPS(w, r, user)
	if !ok {
		return
	}
	if !proof.PanelOnly || proof.Revision != in.ExpectedRevision || len(site.Settings.Domains) != 0 {
		fail(w, http.StatusConflict, "授权入口设置已经变化，请重新核对")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 26*time.Second)
	defer cancel()
	var choices []PhpMyAdminPortalRuntime
	if a.Executor.Call(ctx, http.MethodPost, "/v1/docker/projects/"+proof.ProjectID+"/phpmyadmin-portal-runtimes",
		PhpMyAdminPortalRuntimeRequest{Site: site, NextProject: in.NextProject}, &choices) != nil ||
		len(choices) != 1 || choices[0].ProjectID != in.NextProject || !choices[0].Valid() {
		fail(w, http.StatusConflict, "目标 PHP 运行环境、登录页或数据库连接无法核对")
		return
	}
	previous, valid := PhpMyAdminProxyPort(site.Settings.ProxyURL)
	if !valid {
		fail(w, http.StatusConflict, "原入口端口无法核对")
		return
	}
	latest, err := a.Store.UserAccess(user.ID)
	if err != nil || latest.Revision != access.Revision || !fullAdministrator(latest) || len(latest.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "当前入口操作权限已变化")
		return
	}
	target := choices[0]
	move := PhpMyAdminPortalMove{PreviousProject: proof.ProjectID, PreviousPort: previous,
		NextProject: target.ProjectID, NextPort: target.Port, NextTemplate: target.TemplateID}
	job, err := a.Store.queueSiteSettingsCandidate(site.ID, move.settings(site), proof.Revision, proof.ConfigSHA, "",
		key, user.Username, "", nil, move.NextProject, &move)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	send(w, http.StatusAccepted, map[string]string{"job_id": job})
}
