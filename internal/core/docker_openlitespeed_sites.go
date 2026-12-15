package core

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type OpenLiteSpeedSiteBinding struct {
	Listener string   `json:"listener"`
	Domains  []string `json:"domains"`
}

type OpenLiteSpeedSiteConfig struct {
	Name     string                     `json:"name"`
	Bindings []OpenLiteSpeedSiteBinding `json:"bindings"`
}

type OpenLiteSpeedRewrite struct {
	Enabled             *bool `json:"enabled"`
	AutoLoadHtaccess    *bool `json:"auto_load_htaccess"`
	Partial             bool  `json:"partial"`
	ContextRewriteFiles int   `json:"context_rewrite_files,omitempty"`
}

type OpenLiteSpeedSiteReport struct {
	ProjectID              string                     `json:"project_id"`
	ObservedAt             string                     `json:"observed_at"`
	Partial                bool                       `json:"partial"`
	Sites                  []OpenLiteSpeedSiteConfig  `json:"sites"`
	LogRolling             []OpenLiteSpeedLogRolling  `json:"log_rolling,omitempty"`
	PHPOverrides           *OpenLiteSpeedPHPOverrides `json:"php_overrides,omitempty"`
	UploadLimitsUnverified bool                       `json:"upload_limits_unverified,omitempty"`
	InputLimitsUnverified  bool                       `json:"input_limits_unverified,omitempty"`
	PHPEditable            bool                       `json:"php_editable,omitempty"`
	RewriteEditable        bool                       `json:"rewrite_editable,omitempty"`
	PendingSite            string                     `json:"pending_site,omitempty"`
	Selected               string                     `json:"selected,omitempty"`
	Rewrite                *OpenLiteSpeedRewrite      `json:"rewrite,omitempty"`
}

var openLiteSpeedConfigName = regexp.MustCompile(`^[[:alnum:]_][[:alnum:]_.-]{0,79}$`)

func ValidOpenLiteSpeedConfigName(name string) bool {
	return openLiteSpeedConfigName.MatchString(name)
}

func ValidOpenLiteSpeedBindingDomain(domain string) bool {
	return domain == "*" || (len(domain) <= 253 && ValidDomain(strings.TrimPrefix(strings.ToLower(domain), "*.")))
}

func OpenLiteSpeedSiteSelection(r *http.Request) (string, bool) {
	if r.URL.RawQuery == "" {
		return "", !r.URL.ForceQuery
	}
	values := r.URL.Query()
	site := values["site"]
	if len(values) != 1 || len(site) != 1 || !ValidOpenLiteSpeedConfigName(site[0]) ||
		r.URL.RawQuery != values.Encode() {
		return "", false
	}
	return site[0], true
}

func validOpenLiteSpeedSiteReport(report OpenLiteSpeedSiteReport, id, selected string) bool {
	_, err := time.Parse(time.RFC3339Nano, report.ObservedAt)
	if err != nil || report.ProjectID != id || report.Selected != selected || report.Sites == nil || len(report.Sites) > 128 ||
		(selected == "") != (report.Rewrite == nil) ||
		(report.PHPOverrides != nil && (selected == "" || !ValidOpenLiteSpeedPHPOverrides(*report.PHPOverrides, false))) ||
		((report.PHPEditable || report.UploadLimitsUnverified || report.InputLimitsUnverified) && report.PHPOverrides == nil) ||
		report.Rewrite != nil && (report.Rewrite.ContextRewriteFiles < 0 || report.Rewrite.ContextRewriteFiles > 256) {
		return false
	}
	if len(report.LogRolling) > 2 || selected == "" && len(report.LogRolling) != 0 {
		return false
	}
	logKinds := map[string]bool{}
	for _, log := range report.LogRolling {
		if !log.Valid() || logKinds[log.Kind] {
			return false
		}
		logKinds[log.Kind] = true
	}
	names := make(map[string]bool, len(report.Sites))
	for _, site := range report.Sites {
		if !ValidOpenLiteSpeedConfigName(site.Name) || names[site.Name] || site.Bindings == nil || len(site.Bindings) > 64 {
			return false
		}
		names[site.Name] = true
		listeners := make(map[string]bool, len(site.Bindings))
		for _, binding := range site.Bindings {
			if !ValidOpenLiteSpeedConfigName(binding.Listener) || listeners[binding.Listener] || len(binding.Domains) == 0 || len(binding.Domains) > 128 {
				return false
			}
			listeners[binding.Listener] = true
			domains := make(map[string]bool, len(binding.Domains))
			for _, domain := range binding.Domains {
				key := strings.ToLower(domain)
				if domains[key] || !ValidOpenLiteSpeedBindingDomain(domain) {
					return false
				}
				domains[key] = true
			}
		}
	}
	return (selected == "" || names[selected]) && (report.PendingSite == "" || report.PendingSite == OpenLiteSpeedMain || ValidOpenLiteSpeedConfigName(report.PendingSite))
}

func (a *Server) openLiteSpeedSites(w http.ResponseWriter, r *http.Request, _ identity) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	selected, valid := OpenLiteSpeedSiteSelection(r)
	if !ValidID(id) || !valid {
		fail(w, http.StatusBadRequest, "OpenLiteSpeed 项目标识或网站名称无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	path := "/v1/docker/projects/" + id + "/openlitespeed-sites"
	if selected != "" {
		path += "?site=" + selected
	}
	var report OpenLiteSpeedSiteReport
	if err := a.Executor.Call(ctx, http.MethodGet, path, nil, &report); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if !validOpenLiteSpeedSiteReport(report, id, selected) {
		fail(w, http.StatusBadGateway, "OpenLiteSpeed 网站配置清单无法核对")
		return
	}
	send(w, http.StatusOK, report)
}
