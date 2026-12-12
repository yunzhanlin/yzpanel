package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type publicHTTPKey struct{}

type publicHTTPAccess struct {
	origin      string
	path        string
	tokenPrefix string
}

const publicHTTPTokenMarker = "http."

func (a *Server) publicHTTPAccess(r *http.Request) (publicHTTPAccess, bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().Unmap().IsLoopback() || r.TLS != nil || r.Header.Get("X-Forwarded-Proto") != "http" {
		return publicHTTPAccess{}, false
	}
	current, err := a.Store.PanelAccess()
	if err != nil || !current.HTTPEnabled {
		return publicHTTPAccess{}, false
	}
	if !panelHTTPEntryPattern.MatchString(current.HTTPEntry) && !legacyPanelHTTPEntryPattern.MatchString(current.HTTPEntry) {
		return publicHTTPAccess{}, false
	}
	host := net.JoinHostPort(current.HTTPIP, strconv.Itoa(current.HTTPPort))
	if r.Host != host {
		return publicHTTPAccess{}, false
	}
	origin, path := "http://"+host, "/"+current.HTTPEntry+"/"
	return publicHTTPAccess{origin: origin, path: path, tokenPrefix: publicHTTPTokenMarker + Hash(origin + path)[:32] + "."}, true
}

func publicHTTPFromRequest(r *http.Request) publicHTTPAccess {
	access, _ := r.Context().Value(publicHTTPKey{}).(publicHTTPAccess)
	return access
}

// Cookies are shared across host ports (RFC 6265 section 8.5). Use a stable,
// installation-specific name rather than an Origin/Host header or port. A
// domain-separated HMAC keeps the persistent credential key private and works
// unchanged through supported reverse proxies and public-origin changes.
// This prevents accidental overwrite/logout, NOT confidentiality from an
// untrusted service on another port: browsers still send host cookies to that
// service. Separate trust domains must use separate hostnames and HTTPS.
func (a *Server) sessionCookieName() string {
	mac := hmac.New(sha256.New, a.accountSecretKey)
	_, _ = mac.Write([]byte("yunzhan-session-cookie-namespace-v1"))
	return "panel_session_" + hex.EncodeToString(mac.Sum(nil)[:16])
}

func (a *Server) sessionCookie(r *http.Request) (*http.Cookie, bool, error) {
	var current, legacy []*http.Cookie
	name := a.sessionCookieName()
	access := publicHTTPFromRequest(r)
	if access.origin != "" {
		name += "_http"
	}
	for _, cookie := range r.Cookies() {
		switch cookie.Name {
		case name:
			current = append(current, cookie)
		case "panel_session":
			if access.origin == "" {
				legacy = append(legacy, cookie)
			}
		}
	}
	if len(current) > 1 || len(current) == 0 && len(legacy) > 1 {
		return nil, false, errors.New("ambiguous session cookie")
	}
	if len(current) == 1 {
		if access.origin != "" && !strings.HasPrefix(current[0].Value, access.tokenPrefix) ||
			access.origin == "" && strings.HasPrefix(current[0].Value, publicHTTPTokenMarker) {
			return nil, false, http.ErrNoCookie
		}
		// An invalid or empty new cookie must never fall back to a valid old
		// cookie. Otherwise stale credentials could bypass an explicit logout.
		return current[0], false, nil
	}
	if len(legacy) == 1 {
		if strings.HasPrefix(legacy[0].Value, publicHTTPTokenMarker) {
			return nil, false, http.ErrNoCookie
		}
		return legacy[0], true, nil
	}
	return nil, false, http.ErrNoCookie
}

func (a *Server) migrateSessionCookie(w http.ResponseWriter, r *http.Request, cookie *http.Cookie) {
	var expires int64
	if err := a.Store.DB.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash=?`, Hash(cookie.Value)).Scan(&expires); err != nil {
		return
	}
	remaining := expires - time.Now().Unix()
	if remaining > 0 {
		a.cookie(w, r, cookie.Value, int(remaining))
	}
	// Do not clear the generic legacy cookie: another still-old panel at a
	// different port may legitimately own it. Its token still expires/revokes
	// normally; all new logins and account rotations use only the new name.
}
