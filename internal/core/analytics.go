package core

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/appcatalog"
)

// Independently authored, opt-in browser analytics. Reference plugin source is
// not included or executed. Inputs remain untrusted even with a valid site key.
const analyticsCapacity = 200000
const analyticsReportLimit = 20000
const analyticsReportBytes = 8 << 20

const analyticsGlobalSecondLimit = 100
const analyticsMinuteGrantLimit = analyticsGlobalSecondLimit * 60
const analyticsIdentityMinuteLimit = 1200

//go:embed analytics_tracker.js
var analyticsTracker string

//go:embed analytics_replay_tracker.js
var analyticsReplayTracker string

// Locally bundled standard build, never a third-party network script. Keep the
// complete upstream Apache-2.0 license in every delivered tracker response.
//
//go:embed analytics_vendor/web-vitals-6.2.3.iife.js
var analyticsWebVitals string

//go:embed analytics_vendor/LICENSE.web-vitals
var analyticsWebVitalsLicense string

type AnalyticsConfig struct {
	SiteID            string `json:"site_id"`
	Key               string `json:"key"`
	Enabled           bool   `json:"enabled"`
	Clicks            bool   `json:"clicks"`
	Retention         int    `json:"retention_days"`
	Revision          int64  `json:"revision"`
	ProxyEndpoint     string `json:"proxy_endpoint,omitempty"`
	Geography         *bool  `json:"geography,omitempty"`
	AutoInjectHTML    *bool  `json:"auto_inject_html,omitempty"`
	ClientAddressMode string `json:"client_address_mode,omitempty"`
}

type analyticsRate struct {
	Window int64
	Count  int
}

type AnalyticsEvent struct {
	ID                  string                `json:"id"`
	PageID              string                `json:"page_id"`
	Visitor             string                `json:"visitor"`
	Session             string                `json:"session"`
	Kind                string                `json:"kind"`
	Path                string                `json:"path"`
	Title               string                `json:"title"`
	Referer             string                `json:"referer"`
	Campaign            string                `json:"campaign"`
	UTM                 *analyticsUTM         `json:"utm,omitempty"`
	Duration            float64               `json:"duration"`
	X                   float64               `json:"x"`
	Y                   float64               `json:"y"`
	ClickViewport       string                `json:"click_viewport,omitempty"`
	TTFB                float64               `json:"ttfb"`
	FCP                 float64               `json:"fcp"`
	LCP                 float64               `json:"lcp"`
	CLS                 float64               `json:"cls"`
	CLSAvailable        bool                  `json:"cls_available"`
	INP                 float64               `json:"inp"`
	INPAvailable        bool                  `json:"inp_available"`
	PerformanceSeq      int                   `json:"performance_seq"`
	NavigationSeq       int64                 `json:"navigation_seq,omitempty"`
	RouteReadyMillis    *float64              `json:"route_ready_ms,omitempty"`
	Received            int64                 `json:"received_at"`
	IPHash              string                `json:"-"`
	Browser             string                `json:"browser"`
	Device              string                `json:"device"`
	OperatingSystem     string                `json:"operating_system,omitempty"`
	ScreenBand          string                `json:"screen_band,omitempty"`
	ClientAddressHash   string                `json:"client_address_hash,omitempty"`
	ClientAddressSource string                `json:"client_address_source,omitempty"`
	Geography           *AnalyticsGeography   `json:"geography,omitempty"`
	Replay              *analyticsReplayFrame `json:"replay,omitempty"`
	ingress             analyticsIngress
}

func (s *Store) migrateAnalytics() error {
	_, e := s.DB.Exec(`
CREATE TABLE IF NOT EXISTS analytics_config(site_id TEXT PRIMARY KEY REFERENCES sites(id),public_key TEXT NOT NULL UNIQUE,enabled INTEGER NOT NULL,clicks INTEGER NOT NULL,retention INTEGER NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS analytics_events(site_id TEXT NOT NULL REFERENCES sites(id),id TEXT NOT NULL,received INTEGER NOT NULL,visitor TEXT NOT NULL,session TEXT NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,ip_hash TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(site_id,id));
CREATE INDEX IF NOT EXISTS analytics_event_time ON analytics_events(site_id,received);
CREATE INDEX IF NOT EXISTS analytics_event_session_time ON analytics_events(site_id,session,visitor,received);
CREATE INDEX IF NOT EXISTS analytics_event_retention ON analytics_events(received);
CREATE TABLE IF NOT EXISTS analytics_budget(id INTEGER PRIMARY KEY CHECK(id=1),events INTEGER NOT NULL);
INSERT OR IGNORE INTO analytics_budget SELECT 1,count(*) FROM analytics_events;
CREATE TRIGGER IF NOT EXISTS analytics_event_insert AFTER INSERT ON analytics_events BEGIN UPDATE analytics_budget SET events=events+1 WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS analytics_event_delete AFTER DELETE ON analytics_events BEGIN UPDATE analytics_budget SET events=events-1 WHERE id=1; END;`)
	if e != nil {
		return e
	}
	if e = s.migrateAnalyticsReplay(); e != nil {
		return e
	}
	if e = s.migrateAnalyticsExclusions(); e != nil {
		return e
	}
	if e = s.migrateAnalyticsSavedFunnels(); e != nil {
		return e
	}
	return s.migrateAnalyticsDashboard()
}

func (s *Store) analyticsConfig(id string) (AnalyticsConfig, error) {
	v := AnalyticsConfig{SiteID: id, Retention: 30}
	e := s.DB.QueryRow(`SELECT public_key,enabled,clicks,retention,revision FROM analytics_config WHERE site_id=?`, id).Scan(&v.Key, &v.Enabled, &v.Clicks, &v.Retention, &v.Revision)
	if errors.Is(e, sql.ErrNoRows) {
		return v, nil
	}
	return v, e
}

func (s *Store) saveAnalyticsConfig(ctx context.Context, in AnalyticsConfig) (AnalyticsConfig, error) {
	if !ValidID(in.SiteID) || in.Retention < 1 || in.Retention > 90 || in.Revision < 0 {
		return in, errors.New("统计配置参数无效，保留天数为 1–90")
	}
	if _, e := s.Site(in.SiteID); e != nil {
		return in, errors.New("网站不存在")
	}
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return in, e
	}
	defer tx.Rollback()
	in, e = saveAnalyticsConfigTx(tx, in)
	if e != nil {
		return in, e
	}
	return in, tx.Commit()
}

func analyticsPath(raw string) (string, error) {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("页面路径无效")
	}
	u, e := url.Parse(raw)
	if e != nil || u.IsAbs() || u.Host != "" {
		return "", errors.New("页面路径无效")
	}
	return u.EscapedPath(), nil
}

func validateAnalyticsEvent(v *AnalyticsEvent, clicks bool) error {
	if !ValidID(v.ID) || !ValidID(v.PageID) || !ValidID(v.Visitor) || !ValidID(v.Session) {
		return errors.New("事件标识无效")
	}
	if v.Kind != "pageview" && v.Kind != "engagement" && !analyticsPassivePerformance(v.Kind) && !(v.Kind == "click" && clicks) {
		return errors.New("事件类型无效")
	}
	p, e := analyticsPath(v.Path)
	if e != nil {
		return e
	}
	v.Path = p
	if v.UTM != nil && (v.Kind != "pageview" || !v.UTM.normalize()) {
		return errors.New("UTM 字段无效")
	}
	if len(v.Title) > 256 || len(v.Campaign) > 128 || strings.ContainsAny(v.Title+v.Campaign, "\r\n\x00") {
		return errors.New("事件文本过长或无效")
	}
	for _, n := range []float64{v.Duration, v.X, v.Y, v.TTFB, v.FCP, v.LCP, v.CLS, v.INP} {
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 {
			return errors.New("事件数值无效")
		}
	}
	if v.Duration > 30 || v.X > 100 || v.Y > 100 || v.TTFB > 300000 || v.FCP > 300000 || v.LCP > 300000 || v.CLS > 100 || v.INP > 300000 || v.PerformanceSeq < 0 || v.PerformanceSeq > 240 {
		return errors.New("事件数值超出范围")
	}
	if err := validateAnalyticsRouteTiming(v); err != nil {
		return err
	}
	if err := validateAnalyticsNavigationSequence(v); err != nil {
		return err
	}
	if v.ClickViewport != "" && (v.Kind != "click" || !analyticsClickViewport(v.ClickViewport)) {
		return errors.New("点击屏宽分组无效")
	}
	if v.Kind != "click" {
		v.X = 0
		v.Y = 0
	}
	if v.Kind != "performance" {
		v.TTFB = 0
		v.FCP = 0
		v.LCP = 0
		v.CLS = 0
		v.CLSAvailable = false
		v.INP = 0
		v.INPAvailable = false
		if v.Kind != "route-performance" {
			v.PerformanceSeq = 0
		}
	} else if !v.INPAvailable {
		v.INP = 0
	}
	if v.Kind != "engagement" {
		v.Duration = 0
	}
	if v.Referer != "" {
		u, e := url.Parse(v.Referer)
		if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(u.Host) > 253 {
			return errors.New("来源地址无效")
		}
		v.Referer = strings.ToLower(u.Hostname())
	}
	return nil
}

func analyticsOrigin(site Site, raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	for _, d := range append([]string{site.Domain}, site.Settings.Domains...) {
		if strings.EqualFold(u.Hostname(), strings.Split(d, ":")[0]) {
			return true
		}
	}
	return false
}

func (a *Server) analyticsAllowed(ip string, now time.Time) bool {
	a.analyticsRateMu.Lock()
	defer a.analyticsRateMu.Unlock()
	if !a.analyticsGlobalRateReady(now) || !a.analyticsIdentityRateAllowed(ip, now) {
		return false
	}
	a.analyticsGlobal.Count++
	a.analyticsMinute.Count++
	return true
}

// The caller holds analyticsRateMu. Invalid public requests consume the same
// bounded global budget; new visitor identities cannot bypass this ceiling.
func (a *Server) analyticsGlobalRateReady(now time.Time) bool {
	second := now.Unix()
	minute := second / 60
	// Do not rewind either budget when delayed callers or the wall clock
	// present an older window. One minute admits at most 100 * 60 grants.
	if second < a.analyticsGlobal.Window || minute < a.analyticsMinute.Window {
		return false
	}
	if a.analyticsMinute.Window != minute {
		a.analyticsMinute = analyticsRate{Window: minute}
	}
	if a.analyticsGlobal.Window != second {
		a.analyticsGlobal = analyticsRate{Window: second}
	}
	return a.analyticsGlobal.Count < analyticsGlobalSecondLimit && a.analyticsMinute.Count < analyticsMinuteGrantLimit
}

func (a *Server) analyticsGlobalAllowed(now time.Time) bool {
	a.analyticsRateMu.Lock()
	defer a.analyticsRateMu.Unlock()
	if !a.analyticsGlobalRateReady(now) {
		return false
	}
	a.analyticsGlobal.Count++
	a.analyticsMinute.Count++
	return true
}

func (a *Server) analyticsClientAllowed(identity string, admittedAt, now time.Time) bool {
	a.analyticsRateMu.Lock()
	defer a.analyticsRateMu.Unlock()
	minute := now.Unix() / 60
	if minute < admittedAt.Unix()/60 || minute < a.analyticsMinute.Window {
		return false
	}
	// Site/key lookups and body reads may cross a minute after the first
	// global grant. Re-admit those requests in the allocation window while
	// holding the same mutex; an old grant cannot allocate uncounted entries.
	if minute != admittedAt.Unix()/60 {
		if !a.analyticsGlobalRateReady(now) {
			return false
		}
		a.analyticsGlobal.Count++
		a.analyticsMinute.Count++
	}
	return a.analyticsIdentityRateAllowed(identity, now)
}

// The caller holds analyticsRateMu. Unknown loopback clients use a site-scoped
// pseudonymous visitor key rather than sharing one proxy-wide minute bucket.
func (a *Server) analyticsIdentityRateAllowed(identity string, now time.Time) bool {
	if a.analyticsRates == nil {
		a.analyticsRates = map[string]analyticsRate{}
	}
	minute := now.Unix() / 60
	for k, v := range a.analyticsRates {
		if v.Window != minute {
			delete(a.analyticsRates, k)
		}
	}
	key := Hash(identity)
	v := a.analyticsRates[key]
	if v.Window != minute {
		v = analyticsRate{Window: minute}
	}
	// Every production allocation has a global grant in this same minute.
	// Its capacity must cover the full bounded grant budget, so anonymous
	// visitor churn cannot fill it before unrelated clients exhaust that budget.
	if v.Count >= analyticsIdentityMinuteLimit || len(a.analyticsRates) >= analyticsMinuteGrantLimit && v.Count == 0 {
		return false
	}
	v.Count++
	a.analyticsRates[key] = v
	return true
}

func (a *Server) analyticsSite(r *http.Request) (Site, AnalyticsConfig, error) {
	id, key := r.URL.Query().Get("site"), r.URL.Query().Get("key")
	if !ValidID(id) || !ValidID(key) {
		return Site{}, AnalyticsConfig{}, errors.New("统计标识无效")
	}
	site, e := a.Store.Site(id)
	if e != nil {
		return site, AnalyticsConfig{}, e
	}
	c, e := a.Store.analyticsConfig(id)
	if e != nil || !c.Enabled || !hmac.Equal([]byte(c.Key), []byte(key)) {
		return site, c, errors.New("未开启统计")
	}
	return site, c, nil
}

func (a *Server) analyticsRoutes(m *http.ServeMux) {
	a.analyticsHTMLEngineRoutes(m)
	a.analyticsReplayRoutes(m)
	a.analyticsExclusionRoutes(m)
	a.analyticsSavedFunnelRoutes(m)
	a.analyticsDashboardRoutes(m)
	m.HandleFunc("GET /api/analytics/sites", a.authorize(a.analyticsSiteInventory))
	m.HandleFunc("GET /api/analytics/sites/summary", a.authorize(a.analyticsSiteSummary))
	m.HandleFunc("GET /api/analytics/sites/{id}/advertising", a.authorize(a.analyticsAdvertisingReport))
	m.HandleFunc("GET /api/analytics/sites/{id}/compare", a.authorize(a.analyticsComparePeriods))
	m.HandleFunc("GET /api/analytics/sites/{id}/retention", a.authorize(a.analyticsRetention))
	m.HandleFunc("POST /api/analytics/sites/{id}/retention", a.authorize(a.analyticsRetention))
	m.HandleFunc("GET /api/analytics/sites/{id}/config", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		site, e := a.Store.Site(r.PathValue("id"))
		if e != nil {
			fail(w, 404, "网站不存在")
			return
		}
		v, e := a.Store.analyticsConfig(r.PathValue("id"))
		if e != nil {
			fail(w, 500, "读取统计配置失败")
			return
		}
		v.ProxyEndpoint = site.Settings.AnalyticsEndpoint
		v.AutoInjectHTML = &site.Settings.AnalyticsInjectHTML
		v.Geography = &site.Settings.AnalyticsGeography
		v.ClientAddressMode = "disabled"
		if c := site.Settings; v.Enabled && c.AnalyticsEndpoint != "" {
			v.ClientAddressMode = "legacy_proxy"
			if c.AnalyticsProxyIdentity != "" {
				v.ClientAddressMode = "managed_proxy"
			}
		}
		send(w, 200, v)
	}))
	m.HandleFunc("POST /api/analytics/sites/{id}/config", a.authorize(a.configureAnalyticsProxy))
	m.HandleFunc("GET /api/analytics/sites/{id}/funnel", a.authorize(a.analyticsFunnel))
	m.HandleFunc("GET /api/analytics/sites/{id}/sessions/{session}/activity", a.authorize(a.analyticsSessionActivity))
	m.HandleFunc("GET /api/analytics/sites/{id}/report", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if _, e := a.Store.Site(r.PathValue("id")); e != nil {
			fail(w, 404, "网站不存在")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		out, e := a.Store.analyticsReport(ctx, r.PathValue("id"), r.URL.Query().Get("from"), r.URL.Query().Get("to"), time.Now())
		if e != nil {
			fail(w, 400, e.Error())
			return
		}
		send(w, 200, out)
	}))
	m.HandleFunc("GET /collect/analytics/tracker.js", func(w http.ResponseWriter, r *http.Request) {
		_, c, e := a.analyticsSite(r)
		if e != nil {
			http.Error(w, "Not found", 404)
			return
		}
		a.serveAnalyticsTracker(w, r, c)
	})
	m.HandleFunc("GET /collect/analytics/auto.js", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("site")
		if !ValidID(id) {
			http.Error(w, "Not found", 404)
			return
		}
		site, err := a.Store.Site(id)
		if err != nil || site.Status != "running" || !site.Settings.AnalyticsInjectHTML || site.Settings.AnalyticsEndpoint == "" || !analyticsAutoHost(site, r.Host) {
			http.Error(w, "Not found", 404)
			return
		}
		c, err := a.Store.analyticsConfig(id)
		if err != nil || !c.Enabled || !ValidID(c.Key) {
			http.Error(w, "Not found", 404)
			return
		}
		// This is a first-party public browser script, not a management endpoint.
		// It exposes only the same write-only site key as the manual HTML tag.
		a.serveAnalyticsTracker(w, r, c)
	})
	m.HandleFunc("POST /collect/analytics/event", a.collectAnalytics)
}

func analyticsAutoHost(site Site, raw string) bool {
	host := strings.ToLower(raw)
	if h, _, err := net.SplitHostPort(host); err == nil {
		_, port, _ := net.SplitHostPort(host)
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		host = h
	}
	if !ValidDomain(host) {
		return false
	}
	for _, domain := range append([]string{site.Domain}, site.Settings.Domains...) {
		if host == domain {
			return true
		}
	}
	return false
}

func (a *Server) serveAnalyticsTracker(w http.ResponseWriter, r *http.Request, c AnalyticsConfig) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	configuration := map[string]any{"site": c.SiteID, "key": c.Key, "clicks": c.Clicks, "clickViewport": c.Clicks && a.Store.analyticsLayoutInstalled(r.Context())}
	if a.Store.analyticsHasReceipt(r.Context(), appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		configuration["advertisingUTM"] = true
	}
	replay := ""
	if sample := a.analyticsReplaySample(r.Context(), c.SiteID); sample > 0 {
		configuration["replaySample"] = sample
		replay = analyticsReplayTracker
	}
	cfg, _ := json.Marshal(configuration)
	_, _ = io.WriteString(w, "(()=>{if(navigator.doNotTrack===\"1\"||navigator.globalPrivacyControl===true)return;\n/*\n"+analyticsWebVitalsLicense+"\n*/\n"+analyticsWebVitals+"\nconst config="+string(cfg)+";\n"+analyticsTracker+"\n"+replay+"\n})();")
}

func analyticsClient(agent string) (string, string) {
	s := strings.ToLower(agent)
	browser, device := "Other", "Desktop"
	switch {
	case strings.Contains(s, "bot") || strings.Contains(s, "spider") || strings.Contains(s, "crawler"):
		return "Bot", "Bot"
	case strings.Contains(s, "micromessenger/"):
		browser = "WeChat"
	case strings.Contains(s, "edg/") || strings.Contains(s, "edga/") || strings.Contains(s, "edgios/"):
		browser = "Edge"
	case strings.Contains(s, "firefox/") || strings.Contains(s, "fxios/"):
		browser = "Firefox"
	case strings.Contains(s, "chrome/") || strings.Contains(s, "crios/"):
		browser = "Chrome"
	case strings.Contains(s, "safari/"):
		browser = "Safari"
	}
	if strings.Contains(s, "ipad") || strings.Contains(s, "tablet") {
		device = "Tablet"
	} else if strings.Contains(s, "mobile") || strings.Contains(s, "iphone") || strings.Contains(s, "android") {
		device = "Mobile"
	}
	return browser, device
}

func (a *Server) collectAnalytics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("DNT") == "1" || r.Header.Get("Sec-GPC") == "1" {
		w.WriteHeader(204)
		return
	}
	peer, peerErr := analyticsPeerAddress(r.RemoteAddr)
	if peerErr != nil {
		fail(w, 400, "采集连接地址无效")
		return
	}
	admittedAt := time.Now()
	if !a.analyticsGlobalAllowed(admittedAt) {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "采集请求过于频繁")
		return
	}
	site, c, e := a.analyticsSite(r)
	if e != nil {
		fail(w, 404, "统计未启用")
		return
	}
	if !analyticsOrigin(site, r.Header.Get("Origin")) {
		fail(w, 403, "统计来源不匹配")
		return
	}
	clientAddress, addressSource, addressErr := a.analyticsClientAddress(r, site, peer)
	if addressErr != nil {
		fail(w, 403, addressErr.Error())
		return
	}
	if r.Header.Get("Content-Type") != "application/json" && r.Header.Get("Content-Type") != "text/plain;charset=UTF-8" {
		fail(w, 415, "采集格式不受支持")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var v AnalyticsEvent
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "采集数据无效")
		return
	}
	origin, _ := url.Parse(r.Header.Get("Origin")) // Already accepted by analyticsOrigin.
	client, _ := netip.ParseAddr(clientAddress)
	v.ingress = analyticsIngress{host: strings.ToLower(origin.Hostname()), client: client}

	if v.Kind == "replay" {
		if v.UTM != nil || !ValidID(v.ID) || !ValidID(v.PageID) || !ValidID(v.Visitor) || !ValidID(v.Session) || !v.Replay.valid() {
			fail(w, 400, "会话画面字段无效")
			return
		}
	} else if v.Replay != nil {
		fail(w, 400, "统计事件不能附带会话画面")
		return
	} else if e = validateAnalyticsEvent(&v, c.Clicks); e != nil {
		fail(w, 400, e.Error())
		return
	}
	if v.ClickViewport != "" && !a.Store.analyticsLayoutInstalled(r.Context()) {
		v.ClickViewport = ""
	}
	// A verified address shares a client quota across ingress paths for this
	// site only. The earlier admission still charges the panel-wide limit.
	rateIdentity := "verified-client:" + site.ID + ":" + clientAddress
	if clientAddress == "" {
		rateIdentity = "unverified-proxy-visitor:" + site.ID + ":" + v.Visitor
	}
	if !a.analyticsClientAllowed(rateIdentity, admittedAt, time.Now()) {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "采集请求过于频繁")
		return
	}
	v.Received = time.Now().Unix()
	v.Browser, v.Device = analyticsClient(r.UserAgent())
	v.OperatingSystem = ""
	if v.Kind == "pageview" {
		v.OperatingSystem = analyticsOperatingSystem(r.UserAgent())
	}
	if v.Kind != "pageview" || analyticsScreenLabel(v.ScreenBand) == "" {
		v.ScreenBand = ""
	}
	if v.Device == "Bot" {
		w.WriteHeader(204)
		return
	}
	// Pseudonymous IDs are site-scoped server-side; never retain the raw IP.
	digest := func(value string) string {
		h := hmac.New(sha256.New, a.accountSecretKey)
		_, _ = h.Write([]byte("analytics:" + site.ID + ":" + value))
		return hex.EncodeToString(h.Sum(nil))
	}
	v.Visitor = digest(v.Visitor)
	if v.Kind == "replay" {
		selection, _ := strconv.ParseUint(v.Session[:8], 16, 32)
		v.Session = digest(v.Session)
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		err := a.Store.storeAnalyticsReplay(ctx, site.ID, v, selection, time.Now())
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, errReplayNotActive):
			fail(w, 403, "会话画面采集已关闭或不在抽样范围")
		case errors.Is(err, errReplayPageAbsent):
			fail(w, 409, "页面事件尚未收到")
		case errors.Is(err, errReplayCapacity):
			fail(w, 429, "会话画面达到保存上限")
		default:
			fail(w, 503, "暂时无法保存会话画面")
		}
		return
	}
	v.Session = digest(v.Session)
	v.IPHash = digest(peer.String())
	v.ClientAddressHash = ""
	v.ClientAddressSource = addressSource
	if clientAddress != "" {
		v.ClientAddressHash = digest("client-address-v1:" + clientAddress)
	}
	// Ignore any location fields in an untrusted beacon.
	v.Geography = nil
	if site.Settings.AnalyticsGeography && v.Kind == "pageview" {
		v.Geography = a.analyticsPageGeography(r.Context(), site.ID, clientAddress)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if e = a.Store.storeAnalyticsEvent(ctx, site.ID, c.Retention, v); e != nil {
		fail(w, 503, "采集存储暂不可用或已达到容量上限")
		return
	}
	w.WriteHeader(204)
}

func (s *Store) storeAnalyticsEvent(ctx context.Context, id string, retention int, v AnalyticsEvent) error {
	tx, e := s.DB.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	policy, e := readAnalyticsCollectionExclusions(ctx, tx, id)
	if e != nil || policy.excludesIngress(v.ingress) {
		return e
	}
	excluded, e := policy.excludesPath(v.Path)
	if e != nil || excluded {
		return e
	}

	// Cleanup is bounded and retention is explicit. A full store rejects new data
	// rather than silently evicting arbitrary recent events.
	_, e = tx.ExecContext(ctx, `DELETE FROM analytics_events WHERE rowid IN (SELECT rowid FROM analytics_events WHERE received<? OR (site_id=? AND received<?) LIMIT 500)`, time.Now().Add(-90*24*time.Hour).Unix(), id, time.Now().Add(-time.Duration(retention)*24*time.Hour).Unix())
	if e != nil {
		return e
	}
	var duplicate int
	e = tx.QueryRowContext(ctx, `SELECT count(*) FROM analytics_events WHERE site_id=? AND id=?`, id, v.ID).Scan(&duplicate)
	if e != nil {
		return e
	}
	if duplicate > 0 {
		return tx.Commit()
	}
	var total int
	if e = tx.QueryRowContext(ctx, `SELECT events FROM analytics_budget WHERE id=1`).Scan(&total); e != nil {
		return e
	}
	if total >= analyticsCapacity {
		return errors.New("analytics capacity reached")
	}
	if v.Geography != nil && !v.Geography.Valid() {
		v.Geography = nil
	}
	if v.Geography != nil {
		var allowed bool
		e = tx.QueryRowContext(ctx, `SELECT c.enabled AND json_type(s.settings_json,'$.analytics_geography') IS 'true'
			FROM analytics_config c JOIN sites s ON s.id=c.site_id
			JOIN app_registry_receipts r ON r.app_id='website-analytics' AND r.scope=r.app_id AND r.target=r.app_id
			WHERE c.site_id=? AND r.version IN (?,?,?,?,?,?,?) AND length(r.sha256)=64 AND r.sha256 NOT GLOB '*[^0-9a-f]*'`, id, appcatalog.AnalyticsGeographyVersion, appcatalog.AnalyticsSessionActivityVersion, appcatalog.AnalyticsCampaignAttributionVersion, appcatalog.AnalyticsCollectionExclusionsVersion, appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion).Scan(&allowed)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if !allowed {
			v.Geography = nil
		}
	}
	if v.UTM != nil && !analyticsReceiptVerified(ctx, tx, appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		v.UTM = nil
	}
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO analytics_events VALUES(?,?,?,?,?,?,?,?,?)`, id, v.ID, v.Received, v.Visitor, v.Session, v.Kind, v.Path, v.IPHash, string(data))
	if e != nil {
		return e
	}
	return tx.Commit()
}

// Retention is enforced even when no visitor sends another event. Cleanup is
// bounded so an expired dataset cannot monopolize the control-plane database.
func (s *Store) cleanupAnalytics(ctx context.Context, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM analytics_events WHERE rowid IN (SELECT e.rowid FROM analytics_events e JOIN analytics_config c ON c.site_id=e.site_id WHERE e.received < ? - c.retention*86400 ORDER BY e.received LIMIT 1000)`, now.Unix())
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM analytics_replay_frames WHERE rowid IN (
SELECT f.rowid FROM analytics_replay_frames f LEFT JOIN analytics_config c ON c.site_id=f.site_id
WHERE c.site_id IS NULL OR f.received_ms < ? - min(?,c.retention)*86400000 ORDER BY f.received_ms LIMIT 1000)`, now.UnixMilli(), analyticsReplayDays)
	return err
}

func (a *Server) StartAnalyticsMaintenance(ctx context.Context) {
	go func() {
		timer := time.NewTicker(time.Minute)
		defer timer.Stop()
		for {
			cleanupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := a.Store.cleanupAnalytics(cleanupCtx, time.Now())
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Printf("analytics retention cleanup: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		}
	}()
}

type analyticsDimension struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

func analyticsDimensions(counts map[string]int) []analyticsDimension {
	out := []analyticsDimension{}
	for name, count := range counts {
		out = append(out, analyticsDimension{name, count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Name < out[j].Name
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

type analyticsSession struct {
	ID                 string   `json:"id"`
	Visitor            string   `json:"visitor"`
	Entry              string   `json:"entry"`
	Exit               string   `json:"exit"`
	Source             string   `json:"source"`
	First              int64    `json:"first"`
	Last               int64    `json:"last"`
	Pages              int      `json:"pages"`
	Duration           float64  `json:"duration"`
	Journey            []string `json:"journey"`
	PageOrderSource    string   `json:"page_order_source"`
	PageOrderUncertain bool     `json:"page_order_uncertain"`
	Browser            string   `json:"browser,omitempty"`
	Device             string   `json:"device,omitempty"`
	OperatingSystem    string   `json:"operating_system,omitempty"`
	ScreenSize         string   `json:"screen_size,omitempty"`
	VisitorType        string   `json:"visitor_type,omitempty"`
	EntryTitle         string   `json:"entry_title,omitempty"`
	Country            string   `json:"country_code,omitempty"`
}

type analyticsHeatPoint struct {
	Path  string `json:"path"`
	X     int    `json:"x"`
	Y     int    `json:"y"`
	Count int    `json:"count"`
}

func (s *Store) loadAnalyticsReportEvents(ctx context.Context, id string, from, to time.Time) ([]AnalyticsEvent, bool, error) {
	rows, e := s.DB.QueryContext(ctx, `SELECT data,ip_hash FROM analytics_events WHERE site_id=? AND received>=? AND received<? ORDER BY received DESC,rowid DESC LIMIT ?`, id, from.Unix(), to.Unix(), analyticsReportLimit+1)
	if e != nil {
		return nil, false, e
	}
	events := []AnalyticsEvent{}
	reportBytes, byteLimited := 0, false
	for rows.Next() {
		var raw, ip string
		if e = rows.Scan(&raw, &ip); e != nil {
			rows.Close()
			return nil, false, e
		}
		if reportBytes+len(raw) > analyticsReportBytes {
			byteLimited = true
			break
		}
		reportBytes += len(raw)
		var v AnalyticsEvent
		if e = json.Unmarshal([]byte(raw), &v); e != nil {
			rows.Close()
			return nil, false, e
		}
		v.IPHash = ip
		events = append(events, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, false, e
	}
	partial := len(events) > analyticsReportLimit || byteLimited
	if partial {
		if len(events) > analyticsReportLimit {
			events = events[:analyticsReportLimit]
		}
	}
	return events, partial, nil
}

func (s *Store) analyticsReport(ctx context.Context, id, rawFrom, rawTo string, now time.Time) (map[string]any, error) {
	from, to, e := analyticsWindow(rawFrom, rawTo, now)
	if e != nil {
		return nil, e
	}
	events, partial, e := s.loadAnalyticsReportEvents(ctx, id, from, to)
	if e != nil {
		return nil, e
	}
	firstVisits, e := s.analyticsFirstVisits(ctx, id, from, to)
	if e != nil {
		return nil, e
	}
	trend, newVisitors, trendGranularity := buildAnalyticsTrend(events, firstVisits, from, to)
	pages, sources, browsers, devices, entries, exits, hours, campaigns := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	operatingSystems, screenSizes := map[string]int{}, map[string]int{}
	visitors, ips, active := map[string]bool{}, map[string]bool{}, map[string]bool{}
	clientAddresses := newAnalyticsClientAddresses()
	sessions := map[string]*analyticsSession{}
	sessionPages := map[string][]AnalyticsEvent{}
	heat := map[analyticsHeatPoint]*analyticsHeatPoint{}
	var layouts analyticsHeatLayouts
	layoutEnabled := s.analyticsLayoutInstalled(ctx)
	geographyEnabled := s.analyticsGeographyInstalled(ctx)
	var geography analyticsGeographyReport
	campaignEnabled := s.analyticsHasReceipt(ctx, appcatalog.AnalyticsCampaignAttributionVersion, appcatalog.AnalyticsCollectionExclusionsVersion, appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion)
	var attribution analyticsCampaigns
	// Multiple lifecycle beacons for one navigation are updates, not independent
	// performance samples. Keep the newest sample per visitor/page navigation.
	performance := []AnalyticsEvent{}
	performanceIndex := map[string]int{}
	performancePartial := false
	for _, v := range events {
		key := v.Kind + ":" + v.Visitor + ":" + v.PageID
		if !analyticsPassivePerformance(v.Kind) {
			continue
		}
		if index, exists := performanceIndex[key]; exists {
			// An earlier request may reach the server after the final beacon.
			// INP may decrease when long visits exclude outliers, so neither
			// max(value) nor arrival time identifies the final measurement.
			if v.PerformanceSeq > performance[index].PerformanceSeq {
				performance[index] = v
			}
		} else if len(performance) < 5000 {
			performanceIndex[key] = len(performance)
			performance = append(performance, v)
		} else {
			performancePartial = true
		}
	}
	pv, clicks := 0, 0
	for i := len(events) - 1; i >= 0; i-- {
		v := events[i]
		// A delayed visibility/pagehide performance flush belongs to its
		// original document, not renewed foreground activity or a visit.
		// Keep it in the independent metric aggregation above, but never
		// extend an ended journey or invent an active visitor from it.
		if analyticsPassivePerformance(v.Kind) {
			continue
		}
		ss := sessions[v.Session]
		if ss == nil {
			ss = &analyticsSession{ID: v.Session, Visitor: v.Visitor, First: v.Received, Journey: []string{}}
			sessions[v.Session] = ss
		}
		ss.Last = v.Received
		switch v.Kind {
		case "pageview":
			sessionPages[v.Session] = append(sessionPages[v.Session], v)
			pv++
			clientAddresses.Observe(v)
			if geographyEnabled {
				geography.observe(v.Geography)
			}
			visitors[v.Visitor] = true
			ips[v.IPHash] = true
			pages[v.Path]++
			browsers[v.Browser]++
			devices[v.Device]++
			operatingSystem := v.OperatingSystem
			if operatingSystem == "" {
				operatingSystem = "Unknown"
			}
			operatingSystems[operatingSystem]++
			screenSize := analyticsScreenLabel(v.ScreenBand)
			if screenSize == "" {
				screenSize = "Unknown"
			}
			screenSizes[screenSize]++
			hours[time.Unix(v.Received, 0).UTC().Format("2006-01-02T15:00Z")]++
			source := v.Referer
			if source == "" {
				source = "Direct"
			}
			sources[source]++
			if v.Campaign != "" {
				campaigns[v.Campaign]++
			}
			ss.Pages++
		case "engagement":
			ss.Duration += v.Duration
		case "click":
			clicks++
			x, y := int(math.Min(v.X, 99.999))/5*5, int(math.Min(v.Y, 99.999))/5*5
			if layoutEnabled {
				layouts.observe(v, x, y)
			}
			key := analyticsHeatPoint{Path: v.Path, X: x, Y: y}
			point := heat[key]
			if point == nil && len(heat) < 2000 {
				point = &analyticsHeatPoint{Path: v.Path, X: x, Y: y}
				heat[key] = point
			}
			if point != nil {
				point.Count++
			}
		}
		if v.Received >= now.Add(-5*time.Minute).Unix() && v.Received <= now.Unix() {
			active[v.Visitor] = true
		}
	}
	ssRows := []*analyticsSession{}
	bounces := 0
	duration := float64(0)
	orderingUncertainSessions := 0
	for _, ss := range sessions {
		if ss.Pages == 0 {
			continue
		}
		ordered := analyticsOrderedPageviews(sessionPages[ss.ID])
		if campaignEnabled {
			attribution.observe(ordered)
		}
		ss.PageOrderSource, ss.PageOrderUncertain = ordered.Source, ordered.Uncertain
		if ordered.Uncertain {
			orderingUncertainSessions++
		}
		ss.Entry, ss.Exit = ordered.Events[0].Path, ordered.Events[len(ordered.Events)-1].Path
		ss.Source = ordered.Events[0].Referer
		ss.Browser = ordered.Events[0].Browser
		ss.Device = ordered.Events[0].Device
		ss.OperatingSystem = ordered.Events[0].OperatingSystem
		ss.ScreenSize = analyticsScreenLabel(ordered.Events[0].ScreenBand)
		ss.EntryTitle = ordered.Events[0].Title
		if location := ordered.Events[0].Geography; geographyEnabled && location != nil && location.Valid() {
			ss.Country = location.Country
		}
		firstPageview := ordered.Events[0].Received
		for _, event := range ordered.Events[1:] {
			firstPageview = min(firstPageview, event.Received)
		}
		ss.VisitorType = "returning"
		if firstVisits[ss.Visitor] == firstPageview {
			ss.VisitorType = "first_seen"
		}
		if ss.Source == "" {
			ss.Source = "Direct"
		}
		ss.Journey = []string{}
		for i, page := range ordered.Events {
			if i == 20 {
				break
			}
			ss.Journey = append(ss.Journey, page.Path)
		}
		entries[ss.Entry]++
		exits[ss.Exit]++
		if ss.Pages == 1 && ss.Duration < 10 {
			bounces++
		}
		duration += ss.Duration
		ssRows = append(ssRows, ss)
	}
	sort.Slice(ssRows, func(i, j int) bool {
		if ssRows[i].Last == ssRows[j].Last {
			return ssRows[i].ID < ssRows[j].ID
		}
		return ssRows[i].Last > ssRows[j].Last
	})
	sessionCount := len(ssRows)
	if len(ssRows) > 100 {
		ssRows = ssRows[:100]
	}
	metric := func(fn func(AnalyticsEvent) float64, available func(AnalyticsEvent) bool) map[string]any {
		values := []float64{}
		for _, v := range performance {
			n := fn(v)
			if n > 0 || available != nil && available(v) {
				values = append(values, n)
			}
		}
		sort.Float64s(values)
		out := map[string]any{"samples": len(values)}
		if len(values) > 0 {
			out["p75"] = values[int(math.Ceil(float64(len(values))*.75))-1]
		}
		return out
	}
	heatRows := []*analyticsHeatPoint{}
	for _, point := range heat {
		heatRows = append(heatRows, point)
	}
	sort.Slice(heatRows, func(i, j int) bool {
		x, y := heatRows[i], heatRows[j]
		if x.Path != y.Path {
			return x.Path < y.Path
		}
		if x.X != y.X {
			return x.X < y.X
		}
		return x.Y < y.Y
	})
	bounceRate, avgDuration := float64(0), float64(0)
	if sessionCount > 0 {
		bounceRate = float64(bounces) / float64(sessionCount) * 100
		avgDuration = duration / float64(sessionCount)
	}
	report := map[string]any{"ordering_uncertain_sessions": orderingUncertainSessions, "source": "browser-telemetry", "from": from.Format(time.RFC3339), "to": to.Format(time.RFC3339), "sampled_events": len(events), "partial": partial, "capacity_events": analyticsCapacity, "overview": map[string]any{"pv": pv, "uv": len(visitors), "unique_network_peers": len(ips), "sessions": sessionCount, "active_visitors": len(active), "clicks": clicks, "bounce_rate": bounceRate, "avg_engagement_seconds": avgDuration}, "pages": analyticsDimensions(pages), "sources": analyticsDimensions(sources), "browsers": analyticsDimensions(browsers), "devices": analyticsDimensions(devices), "entry_pages": analyticsDimensions(entries), "exit_pages": analyticsDimensions(exits), "hours": analyticsDimensions(hours), "campaigns": analyticsDimensions(campaigns), "sessions": ssRows, "heatmap": heatRows, "client_addresses": clientAddresses.Report(), "performance_pages": analyticsPerformanceByPage(performance, partial || performancePartial), "performance": map[string]any{"ttfb": metric(func(v AnalyticsEvent) float64 { return v.TTFB }, nil), "fcp": metric(func(v AnalyticsEvent) float64 { return v.FCP }, nil), "lcp": metric(func(v AnalyticsEvent) float64 { return v.LCP }, nil), "cls": metric(func(v AnalyticsEvent) float64 { return v.CLS }, func(v AnalyticsEvent) bool { return v.CLSAvailable }), "inp": metric(func(v AnalyticsEvent) float64 { return v.INP }, func(v AnalyticsEvent) bool { return v.INPAvailable })}, "limitations": []string{"浏览器标识是伪匿名标识，不等于真实人数；清除存储会成为新访客。", "访问旅程在同一浏览器会话拥有完整且无冲突的访问序号时按浏览器报告顺序显示；缺少或冲突的序号保留服务端接收顺序并标为待核对。时间始终为服务器接收时间，网络延迟可能导致其与浏览顺序不同；不改写旧记录，不作为业务审计。", "报告最多聚合最近 20000 条窗口内事件，截断时明确标记；会话跨窗口或截断会影响跳出和旅程。", "原始 IP 不保留；网络对端数量在反向代理后可能是代理数。客户端地址单独统计直接连接或受保护采集代理传递的站点隔离摘要；未核实和旧数据单列，不补造地址或人数。", "点击热图记录归一化文档坐标和粗粒度屏宽分组。旧点击保留为未知屏宽。采集器不读取表单、页面内容或截图。漏斗在独立页按页面路径计算，不作为支付或业务审计。", "性能按导航去重，最多采样最近 5000 次导航；INP 来自本地打包 web-vitals 6.2.3 标准库，只发送数值；不支持或未测量交互时保持无样本。逐页性能按文档或 SPA 分开，最多展示 100 个路径/类型组，达到采样或分组上限明确标记部分结果。SPA 路由就绪耗时仅在网站显式接入后，从路径变更到该网站确认就绪，未接入不生成数值；不冒充 SPA 的 LCP/INP，也不能替代实验室性能测试。"}}
	report["operating_systems"] = analyticsDimensions(operatingSystems)
	report["screen_sizes"] = analyticsDimensions(screenSizes)
	report["trend"] = trend
	report["trend_granularity"] = trendGranularity
	report["new_visitors"] = newVisitors
	report["page_breakdown"] = analyticsPageBreakdown(events, sessions)
	sourceBreakdown, sourceChannels, err := s.analyticsSourceBreakdown(ctx, id, events, sessions)
	if err != nil {
		return nil, err
	}
	report["source_breakdown"], report["source_channels"] = sourceBreakdown, sourceChannels
	if layoutEnabled {
		report["heatmap_layouts"] = layouts.report(partial)
	}
	if geographyEnabled {
		report["geography"] = geography.result(partial)
	}
	if campaignEnabled {
		report["campaign_attribution"] = attribution.report(partial)
	}
	return report, nil
}
