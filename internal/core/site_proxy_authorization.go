package core

import (
	"errors"
	"slices"
)

var errSiteProxyAdminRequired = errors.New("创建、更改或启用自定义反向代理需要完整管理员权限")

func requireSiteProxyAdmin(db accessReader, actorID string) error {
	access, err := readUserAccess(db, actorID)
	if err != nil || !fullAdministrator(access) {
		return errSiteProxyAdminRequired
	}
	return nil
}

func authorizeSiteProxyActivation(db accessReader, actorID string, site Site) error {
	settings := site.Settings
	if settings.Mode != "proxy" || settings.LoadBalanceDomain != "" {
		return nil
	}
	// Only an authoritative binding for the exact stored application backend
	// allows delegated activation. Historical custom proxies have no such record.
	var port int
	if err := db.QueryRow(`SELECT host_port FROM app_site_bindings WHERE site_id=?`, site.ID).Scan(&port); err == nil && appSiteSettingsMatch(settings, port) {
		return nil
	}
	return requireSiteProxyAdmin(db, actorID)
}

func authorizeSiteProxyChange(db accessReader, actorID string, site Site, next SiteSettings) error {
	previous := site.Settings
	next = DefaultSiteSettings(next)
	if previous.Mode != "proxy" && next.Mode != "proxy" {
		return nil
	}
	if previous.Mode != next.Mode || previous.ProxyURL != next.ProxyURL || previous.ProxyPreserveHost != next.ProxyPreserveHost ||
		(previous.LoadBalanceDomain != "" && next.LoadBalanceDomain == "") {
		return requireSiteProxyAdmin(db, actorID)
	}
	if next.PublicIngress && !previous.PublicIngress {
		return authorizeSiteProxyActivation(db, actorID, site)
	}
	if next.ProxyPreserveHost {
		for _, domain := range next.Domains {
			if !slices.Contains(previous.Domains, domain) {
				return authorizeSiteProxyActivation(db, actorID, site)
			}
		}
	}
	return nil
}
