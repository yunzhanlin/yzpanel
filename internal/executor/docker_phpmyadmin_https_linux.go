//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"local/panel/internal/core"
)

func (s *Service) readPhpMyAdminHTTPS(ctx context.Context, projectID string, site core.Site) (core.PhpMyAdminHTTPSReport, error) {
	report := core.PhpMyAdminHTTPSReport{ProjectID: projectID, PhpMyAdminHTTPSCandidate: core.PhpMyAdminHTTPSCandidate{
		SiteID: site.ID, Domain: site.Domain, Revision: site.SettingsRevision, PanelOnly: site.Settings.PhpMyAdminPanelProject != "",
	}}
	err := withVerifiedPhpMyAdmin(ctx, projectID, func(project composeMetadata, _ phpMyAdminInspection, _ string) error {
		if !core.PhpMyAdminMatchesHTTPSProxy(site, project.HostPort) || core.ValidateSite(site.Name, site.Slug) != nil ||
			core.ValidateSiteSettings(site.Settings, site.Domain, site.PHPVersionID) != nil ||
			report.PanelOnly && site.Settings.PhpMyAdminPanelProject != project.ID {
			return errors.New("网站不是此项目的受管 HTTPS 入口")
		}
		config := filepath.Join(s.Config.ConfDir, site.ID+".conf")
		public := filepath.Join(s.Config.SitesDir, site.ID, "public")
		expected, err := s.renderManagedSiteConfig(ctx, site, public, true)
		raw, readErr := readPHPSwitchConfig(config)
		if err != nil || readErr != nil || string(raw) != expected {
			return errors.New("已部署反代配置和当前网站设置不一致")
		}
		if err := verifySitePublicIngress(ctx, site, false); err != nil {
			return errors.New("站点 HTTPS、实际证书或 HTTP 跳转未通过检查")
		}
		if err := verifyPhpMyAdminHTTPSLogin(ctx, site, project.HostPort); err != nil {
			return err
		}
		raw, readErr = readPHPSwitchConfig(config)
		if readErr != nil || string(raw) != expected {
			return errors.New("反代配置已变化，请重新核对")
		}
		report.ConfigSHA = core.Hash(expected)
		return nil
	})
	report.ObservedAt = core.Now()
	return report, err
}

func verifyPhpMyAdminHTTPSLogin(ctx context.Context, site core.Site, port int) error {
	client, err := siteHTTPSClient(site, site.Domain)
	if err != nil {
		return errors.New("无法核对 HTTPS 登录页证书")
	}
	defer client.CloseIdleConnections()
	endpoint := "https://127.0.0.1:443/"
	if site.Settings.PhpMyAdminPanelProject != "" {
		if err := verifyPhpMyAdminPortalStatus(ctx, client, site.Domain, endpoint, http.StatusForbidden); err != nil {
			return err
		}
		if err := verifyPhpMyAdminPortalStatus(ctx, client, site.Domain, endpoint+strings.TrimPrefix(core.PhpMyAdminPortalPath, "/")+"launch",
			http.StatusOK); err != nil {
			return err
		}
		endpoint = fmt.Sprintf("http://127.0.0.1:%d/", port)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	request.Host = site.Domain
	reply, err := client.Do(request)
	if err != nil {
		return errors.New("无法读取 HTTPS phpMyAdmin 登录页")
	}
	defer reply.Body.Close()
	// No database credentials or browser cookies are attached to the probe.
	const limit = 256 << 10
	body, err := io.ReadAll(io.LimitReader(reply.Body, limit+1))
	if err != nil || len(body) > limit || reply.StatusCode != http.StatusOK ||
		!strings.HasPrefix(reply.Header.Get("Content-Type"), "text/html") ||
		!phpMyAdminLoginForm(string(body)) {
		return errors.New("HTTPS 入口未返回可识别的 phpMyAdmin 登录表单")
	}
	return nil
}

func verifyPhpMyAdminPortalStatus(ctx context.Context, client *http.Client, domain, target string, want int) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	request.Host = domain
	reply, err := client.Do(request)
	if err != nil {
		return errors.New("无法读取面板授权入口")
	}
	defer reply.Body.Close()
	if reply.StatusCode != want {
		return errors.New("HTTPS 子路径或面板授权状态与配置不符")
	}
	return nil
}

func phpMyAdminLoginForm(html string) bool {
	return strings.Contains(html, `name="pma_username"`) && strings.Contains(html, `name="pma_password"`)
}

func (s *Service) servePhpMyAdminHTTPS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !core.ValidID(id) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "phpMyAdmin 项目标识无效"})
		return
	}
	var site core.Site
	if !readJSON(w, r, &site) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 23*time.Second)
	defer cancel()
	result, err := s.readPhpMyAdminHTTPS(ctx, id, site)
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	respond(w, http.StatusOK, result)
}
