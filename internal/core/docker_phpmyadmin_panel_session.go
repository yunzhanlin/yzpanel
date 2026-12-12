package core

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PhpMyAdminPanelHeader   = "X-Yunzhan-PMA-Site"
	PhpMyAdminPortalPath    = "/__yunzhan_phpmyadmin/"
	phpMyAdminPortalCookie  = "__Host-yunzhan-phpmyadmin"
	phpMyAdminTicketLife    = time.Minute
	phpMyAdminPortalLife    = 15 * time.Minute
	phpMyAdminPortalMaximum = 128
)

type phpMyAdminPrincipal struct {
	User, PanelSession, Site, Project, Domain string
	AccessRevision, SiteRevision              int64
}

type phpMyAdminPortalGrant struct {
	Principal phpMyAdminPrincipal
	Expires   time.Time
}

type phpMyAdminPortalSessions struct {
	mu       sync.Mutex
	tickets  map[string]phpMyAdminPortalGrant
	sessions map[string]phpMyAdminPortalGrant
}

func (g *phpMyAdminPortalSessions) issue(principal phpMyAdminPrincipal, now time.Time) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tickets == nil {
		g.tickets = make(map[string]phpMyAdminPortalGrant)
	}
	for hash, grant := range g.tickets {
		if !grant.Expires.After(now) {
			delete(g.tickets, hash)
		}
	}
	if len(g.tickets) >= phpMyAdminPortalMaximum {
		return "", false
	}
	ticket := Token()
	g.tickets[Hash(ticket)] = phpMyAdminPortalGrant{Principal: principal, Expires: now.Add(phpMyAdminTicketLife)}
	return ticket, true
}

func (g *phpMyAdminPortalSessions) redeem(ticket string, site Site, now time.Time) (string, phpMyAdminPortalGrant, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	hash := Hash(ticket)
	grant, ok := g.tickets[hash]
	if !ok || !grant.Expires.After(now) || !grant.Principal.matches(site) {
		return "", phpMyAdminPortalGrant{}, false
	}
	delete(g.tickets, hash)
	if g.sessions == nil {
		g.sessions = make(map[string]phpMyAdminPortalGrant)
	}
	for key, active := range g.sessions {
		if !active.Expires.After(now) {
			delete(g.sessions, key)
		}
	}
	if len(g.sessions) >= phpMyAdminPortalMaximum {
		return "", phpMyAdminPortalGrant{}, false
	}
	secret := Token()
	grant.Expires = now.Add(phpMyAdminPortalLife)
	g.sessions[Hash(secret)] = grant
	return secret, grant, true
}

func (g *phpMyAdminPortalSessions) read(secret string, site Site, now time.Time) (phpMyAdminPortalGrant, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	grant, ok := g.sessions[Hash(secret)]
	return grant, ok && grant.Expires.After(now) && grant.Principal.matches(site)
}

func (p phpMyAdminPrincipal) matches(site Site) bool {
	return p.Site == site.ID && p.Domain == site.Domain && p.Project == site.Settings.PhpMyAdminPanelProject &&
		p.SiteRevision == site.SettingsRevision
}

func (a *Server) phpMyAdminPrincipalActive(p phpMyAdminPrincipal, now time.Time) bool {
	session, err := a.Store.sessionIdentity(p.PanelSession, now)
	if err != nil || session.ID != p.User {
		return false
	}
	access, err := a.Store.UserAccess(p.User)
	return err == nil && access.Revision == p.AccessRevision && fullAdministrator(access) && len(access.SiteIDs) == 0
}

func (a *Server) servePhpMyAdminPortal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.Header.Get(PhpMyAdminPanelHeader)
	remote, _, addressErr := net.SplitHostPort(r.RemoteAddr)
	if addressErr != nil || !net.ParseIP(remote).IsLoopback() || !ValidID(id) || r.Header.Get("X-Forwarded-Proto") != "https" {
		fail(w, http.StatusNotFound, "访问入口不存在")
		return
	}
	site, err := a.Store.Site(id)
	port, valid := PhpMyAdminProxyPort(site.Settings.ProxyURL)
	access, accessErr := a.Store.PanelAccess()
	if err != nil || accessErr != nil || !valid || !ValidID(site.Settings.PhpMyAdminPanelProject) ||
		site.Domain != r.Host || site.Domain == access.Domain || !PhpMyAdminMatchesHTTPSProxy(site, port) {
		fail(w, http.StatusNotFound, "访问入口不存在")
		return
	}
	var project string
	var boundPort int
	if err := a.Store.DB.QueryRowContext(r.Context(), `SELECT project_id,host_port FROM app_site_bindings WHERE site_id=?`, site.ID).
		Scan(&project, &boundPort); err != nil || project != site.Settings.PhpMyAdminPanelProject || boundPort != port {
		fail(w, http.StatusNotFound, "访问入口绑定已变化")
		return
	}
	now := time.Now()
	switch r.URL.Path {
	case PhpMyAdminPortalPath + "launch":
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			fail(w, http.StatusBadRequest, "入口请求无效")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(phpMyAdminPortalHTML))
	case PhpMyAdminPortalPath + "launch.js":
		if r.Method != http.MethodGet {
			fail(w, http.StatusBadRequest, "入口请求无效")
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(phpMyAdminPortalScript))
	case PhpMyAdminPortalPath + "redeem":
		if r.Method != http.MethodPost || r.URL.RawQuery != "" ||
			r.Header.Get("Origin") != "https://"+site.Domain || r.Header.Get("Content-Type") != "application/json" {
			fail(w, http.StatusForbidden, "入口授权来源无效")
			return
		}
		var in struct {
			Ticket string `json:"ticket"`
		}
		if !decode(w, r, &in) {
			return
		}
		if !lowerHex(in.Ticket, 64) {
			fail(w, http.StatusForbidden, "入口授权无效或已使用")
			return
		}
		value, grant, ok := a.phpMyAdminPortal.redeem(in.Ticket, site, now)
		if !ok || !a.phpMyAdminPrincipalActive(grant.Principal, now) {
			fail(w, http.StatusForbidden, "入口授权无效或已使用")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: phpMyAdminPortalCookie, Value: value, Path: "/", Secure: true,
			HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(phpMyAdminPortalLife / time.Second)})
		send(w, http.StatusOK, map[string]bool{"authorized": true})
	default:
		token, err := r.Cookie(phpMyAdminPortalCookie)
		if err != nil || !lowerHex(token.Value, 64) {
			fail(w, http.StatusForbidden, "请从云栈面板打开 phpMyAdmin")
			return
		}
		grant, ok := a.phpMyAdminPortal.read(token.Value, site, now)
		if !ok || !a.phpMyAdminPrincipalActive(grant.Principal, now) {
			fail(w, http.StatusForbidden, "面板授权已失效，请重新打开 phpMyAdmin")
			return
		}
		w.Header().Del("Content-Security-Policy")
		phpMyAdminPortalProxy(site.Domain, port).ServeHTTP(w, r)
	}
}

func phpMyAdminPortalProxy(domain string, port int) *httputil.ReverseProxy {
	origin := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(origin)
			p.Out.Host = domain
			p.Out.Header.Set("X-Forwarded-Proto", "https")
			p.Out.Header.Del(PhpMyAdminPanelHeader)
			p.Out.Header.Del("Authorization")
			p.Out.Header.Del("Cookie")
			for _, cookie := range p.In.Cookies() {
				if !phpMyAdminReservedCookie(cookie.Name) {
					p.Out.AddCookie(cookie)
				}
			}
		},
		Transport: phpMyAdminPortalTransport,
		ModifyResponse: func(response *http.Response) error {
			response.Header.Del("X-Accel-Redirect")
			cookies := response.Cookies()
			response.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				if !phpMyAdminReservedCookie(cookie.Name) {
					cookie.Domain = ""
					cookie.Secure = true
					response.Header.Add("Set-Cookie", cookie.String())
				}
			}
			response.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			fail(w, http.StatusBadGateway, "phpMyAdmin 容器暂不可用")
		},
	}
}

var phpMyAdminPortalTransport = &http.Transport{
	Proxy: nil,
	DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
	},
	ResponseHeaderTimeout: 45 * time.Second,
	IdleConnTimeout:       30 * time.Second,
	MaxIdleConns:          24,
}

func phpMyAdminReservedCookie(name string) bool {
	name = strings.ToLower(name)
	return name == strings.ToLower(phpMyAdminPortalCookie) || strings.Contains(name, "panel_session")
}

const phpMyAdminPortalHTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>phpMyAdmin</title><script defer src="./launch.js"></script></head><body><main><p id="portal-status" role="status">正在确认云栈面板授权…</p></main></body></html>`

const phpMyAdminPortalScript = `"use strict";
const status = document.getElementById("portal-status");
const ticket = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
if (!/^[a-f0-9]{64}$/.test(ticket)) {
  status.textContent = "请从云栈面板打开 phpMyAdmin。";
} else {
  fetch("./redeem", {
    method: "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ticket})
  }).then(reply => {
    if (!reply.ok) throw new Error("denied");
    location.replace("/");
  }).catch(() => {
    status.textContent = "授权未通过，请返回云栈面板重新打开 phpMyAdmin。";
  });
}`
