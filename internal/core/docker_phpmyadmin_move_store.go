package core

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
)

type PhpMyAdminPortalMove struct {
	PreviousProject string `json:"previous_project"`
	PreviousPort    int    `json:"previous_port"`
	NextProject     string `json:"next_project"`
	NextPort        int    `json:"next_port"`
	NextTemplate    string `json:"next_template"`
}

func (m PhpMyAdminPortalMove) valid() bool {
	return ValidID(m.PreviousProject) && ValidID(m.NextProject) && m.PreviousProject != m.NextProject &&
		m.PreviousPort >= 1024 && m.PreviousPort <= 65535 && m.NextPort >= 1024 && m.NextPort <= 65535 &&
		m.PreviousPort != m.NextPort && IsPhpMyAdminTemplate(m.NextTemplate)
}

func (m PhpMyAdminPortalMove) matches(site Site, next SiteSettings) bool {
	if !m.valid() || site.Settings.PhpMyAdminPanelProject != m.PreviousProject || len(site.Settings.Domains) != 0 ||
		!PhpMyAdminMatchesHTTPSProxy(site, m.PreviousPort) {
		return false
	}
	return reflect.DeepEqual(DefaultSiteSettings(m.settings(site)), DefaultSiteSettings(next))
}

func (m PhpMyAdminPortalMove) SourceSite(next Site) (Site, bool) {
	port, valid := PhpMyAdminProxyPort(next.Settings.ProxyURL)
	if !m.valid() || !valid || port != m.NextPort || next.Settings.PhpMyAdminPanelProject != m.NextProject ||
		!PhpMyAdminMatchesHTTPSProxy(next, m.NextPort) || len(next.Settings.Domains) != 0 {
		return Site{}, false
	}
	next.Settings.ProxyURL = fmt.Sprintf("http://127.0.0.1:%d", m.PreviousPort)
	next.Settings.PhpMyAdminPanelProject = m.PreviousProject
	return next, true
}

func (m PhpMyAdminPortalMove) settings(site Site) SiteSettings {
	next := site.Settings
	next.PhpMyAdminPanelProject = m.NextProject
	next.ProxyURL = fmt.Sprintf("http://127.0.0.1:%d", m.NextPort)
	return next
}

func reservedPhpMyAdminProject(q interface{ QueryRow(string, ...any) *sql.Row }, project, except string) (string, error) {
	var name string
	err := q.QueryRow(`SELECT s.name FROM jobs j JOIN sites s ON s.id=j.site_id
		WHERE j.id<>? AND j.kind='configure_site'
			AND (j.state IN ('queued','running','needs_attention') OR (j.state='failed' AND s.status='needs_attention'))
			AND CASE WHEN json_valid(j.payload) THEN json_extract(j.payload,'$.phpmyadmin_move.next_project')=? ELSE 0 END
		LIMIT 1`, except, project).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

func reservePhpMyAdminPortalMove(tx *sql.Tx, siteID string, m PhpMyAdminPortalMove) error {
	var project string
	var port int
	err := tx.QueryRow(`SELECT project_id,host_port FROM app_site_bindings WHERE site_id=?`, siteID).Scan(&project, &port)
	if err != nil || project != m.PreviousProject || port != m.PreviousPort {
		return errors.New("phpMyAdmin 原入口绑定已变化")
	}
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM app_site_bindings WHERE project_id=?`, m.NextProject).Scan(&count); err != nil || count != 0 {
		return errors.New("目标项目已绑定其他网站或无法核对")
	}
	if name, err := reservedPhpMyAdminProject(tx, m.NextProject, ""); err != nil || name != "" {
		return errors.New("目标项目已有未完成的入口切换")
	}
	return nil
}

func finishPhpMyAdminPortalMove(tx *sql.Tx, siteID string, settings SiteSettings, m PhpMyAdminPortalMove) error {
	port, ok := PhpMyAdminProxyPort(settings.ProxyURL)
	if !m.valid() || !ok || port != m.NextPort || settings.PhpMyAdminPanelProject != m.NextProject {
		return errors.New("phpMyAdmin 切换任务与实际候选配置不一致")
	}
	result, err := tx.Exec(`UPDATE app_site_bindings SET project_id=?,host_port=?
		WHERE site_id=? AND project_id=? AND host_port=?`, m.NextProject, m.NextPort, siteID, m.PreviousProject, m.PreviousPort)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errors.New("无法提交 phpMyAdmin 的新入口绑定")
	}
	return nil
}
