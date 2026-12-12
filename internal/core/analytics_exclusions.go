package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"local/panel/internal/appcatalog"
)

const analyticsExclusionLimit = 64

type analyticsExclusions struct {
	Revision int64    `json:"revision"`
	Paths    []string `json:"paths"`
	Hosts    []string `json:"hosts"`
	CIDRs    []string `json:"cidrs"`
}

type analyticsIngress struct {
	host   string
	client netip.Addr
}

func defaultAnalyticsExclusions() analyticsExclusions {
	return analyticsExclusions{Paths: []string{}, Hosts: []string{}, CIDRs: []string{}}
}

func analyticsExclusionPath(raw string) (string, error) {
	canonical, err := analyticsPath(raw)
	if err != nil {
		return "", err
	}
	decoded, err := url.PathUnescape(canonical)
	if err != nil {
		return "", errors.New("页面路径无效")
	}
	return path.Clean(decoded), nil
}

func normalizeAnalyticsExclusionPath(value string) (string, error) {
	base, subtree := strings.CutSuffix(value, "/*")
	if strings.ContainsAny(base, "*?#") {
		return "", errors.New("请输入绝对路径或以 /* 结尾的目录规则")
	}
	if subtree && base == "" {
		return "/*", nil
	}
	plain, err := analyticsExclusionPath(base)
	if err != nil || strings.ContainsAny(plain, "*\r\n\x00\\") {
		return "", errors.New("请输入绝对路径或以 /* 结尾的目录规则")
	}
	out := (&url.URL{Path: plain}).EscapedPath()
	if subtree {
		out = strings.TrimSuffix(out, "/") + "/*"
	}
	return out, nil
}

func normalizeAnalyticsExclusionHost(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	host := strings.TrimPrefix(value, "*.")
	if addr, err := netip.ParseAddr(host); err == nil && host == value && addr.Zone() == "" {
		return addr.Unmap().String(), nil
	}
	if !ValidDomain(host) && !(host == value && host == "localhost") {
		return "", errors.New("请输入域名、IP 或以 *. 开头的子域名规则")
	}
	return value, nil
}

func normalizeAnalyticsExclusionNetwork(value string) (string, error) {
	if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" {
		return address.Unmap().String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", errors.New("请输入 IPv4、IPv6 或 CIDR 网段")
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return "", errors.New("IPv4 映射网段的前缀至少为 96")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked().String(), nil
}

func (p *analyticsExclusions) normalize() error {
	if p.Revision < 0 || p.Revision == math.MaxInt64 {
		return errors.New("规则版本无效")
	}
	for _, group := range []struct {
		label string
		rows  *[]string
		parse func(string) (string, error)
	}{
		{"URI", &p.Paths, normalizeAnalyticsExclusionPath},
		{"Host", &p.Hosts, normalizeAnalyticsExclusionHost},
		{"IP", &p.CIDRs, normalizeAnalyticsExclusionNetwork},
	} {
		if *group.rows == nil || len(*group.rows) > analyticsExclusionLimit {
			return fmt.Errorf("%s 规则须为列表，每类最多 %d 条", group.label, analyticsExclusionLimit)
		}
		values := make([]string, 0, len(*group.rows))
		seen := make(map[string]bool, len(*group.rows))
		for i, raw := range *group.rows {
			value, err := group.parse(strings.TrimSpace(raw))
			if err != nil {
				return fmt.Errorf("%s 第 %d 条规则无效: %w", group.label, i+1, err)
			}
			if !seen[value] {
				seen[value] = true
				values = append(values, value)
			}
		}
		*group.rows = values
	}
	return nil
}

func readAnalyticsExclusions(ctx context.Context, db analyticsReceiptReader) (analyticsExclusions, error) {
	return scanAnalyticsExclusions(db.QueryRowContext(ctx, "SELECT revision,rules_json FROM analytics_exclusions WHERE id=1"))
}

func readSiteAnalyticsExclusions(ctx context.Context, db analyticsReceiptReader, site string) (analyticsExclusions, error) {
	return scanAnalyticsExclusions(db.QueryRowContext(ctx, "SELECT revision,rules_json FROM analytics_site_exclusions WHERE site_id=?", site))
}

func scanAnalyticsExclusions(row *sql.Row) (analyticsExclusions, error) {
	policy := defaultAnalyticsExclusions()
	var raw string
	var revision int64
	err := row.Scan(&revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return policy, nil
	}
	if err != nil {
		return policy, err
	}
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return policy, err
	}
	policy.Revision = revision
	err = policy.normalize()
	return policy, err
}

// Collection checks both policies inside the transaction that stores the event
// or frame. Neither rule scope can re-enable a match excluded by the other.
func readAnalyticsCollectionExclusions(ctx context.Context, tx *sql.Tx, site string) (analyticsExclusions, error) {
	global, err := readAnalyticsExclusions(ctx, tx)
	if err != nil {
		return global, err
	}
	local, err := readSiteAnalyticsExclusions(ctx, tx, site)
	if err != nil {
		return global, err
	}
	global.Paths = append(global.Paths, local.Paths...)
	global.Hosts = append(global.Hosts, local.Hosts...)
	global.CIDRs = append(global.CIDRs, local.CIDRs...)
	return global, nil
}

func (s *Store) migrateAnalyticsExclusions() error {
	_, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS analytics_exclusions (
		id INTEGER PRIMARY KEY CHECK(id=1),
		revision INTEGER NOT NULL CHECK(revision>0),
		rules_json TEXT NOT NULL CHECK(json_valid(rules_json) AND length(rules_json)<=65536)
	);
	CREATE TABLE IF NOT EXISTS analytics_site_exclusions (
		site_id TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
		revision INTEGER NOT NULL CHECK(revision>0),
		rules_json TEXT NOT NULL CHECK(json_valid(rules_json) AND length(rules_json)<=65536)
	)`)
	return err
}

func (p analyticsExclusions) excludesIngress(ingress analyticsIngress) bool {
	for _, rule := range p.Hosts {
		tail, wildcard := strings.CutPrefix(rule, "*.")
		if ingress.host == rule || wildcard && strings.HasSuffix(ingress.host, "."+tail) {
			return true
		}
	}
	if ingress.client.IsValid() {
		client := ingress.client.Unmap()
		for _, rule := range p.CIDRs {
			if addr, err := netip.ParseAddr(rule); err == nil {
				if addr == client {
					return true
				}
			} else if prefix, err := netip.ParsePrefix(rule); err == nil && prefix.Contains(client) {
				return true
			}
		}
	}
	return false
}

func (p analyticsExclusions) excludesPath(eventPath string) (bool, error) {
	if len(p.Paths) == 0 {
		return false, nil
	}
	observed, err := analyticsExclusionPath(eventPath)
	if err != nil {
		return false, err
	}
	for _, rule := range p.Paths {
		base, subtree := strings.CutSuffix(rule, "/*")
		plain, _ := url.PathUnescape(base)
		if observed == plain || subtree && strings.HasPrefix(observed, plain+"/") {
			return true, nil
		}
	}
	return false, nil
}

func (a *Server) analyticsExclusionRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/analytics/exclusions", a.authorize(a.analyticsExclusions))
	m.HandleFunc("PUT /api/analytics/exclusions", a.authorize(a.analyticsExclusions))
	m.HandleFunc("GET /api/analytics/sites/{id}/exclusions", a.authorize(a.analyticsExclusions))
	m.HandleFunc("PUT /api/analytics/sites/{id}/exclusions", a.authorize(a.analyticsExclusions))
}

func (a *Server) analyticsExclusions(w http.ResponseWriter, r *http.Request, u identity) {
	w.Header().Set("Cache-Control", "private, no-store")
	ctx := r.Context()
	var in analyticsExclusions
	if r.Method == http.MethodPut && !decode(w, r, &in) {
		return
	}
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503, "暂时无法访问采集排除规则")
		return
	}
	defer tx.Rollback()
	access, err := readUserAccessContext(ctx, tx, u.ID)
	if err != nil || !fullAdministrator(access) {
		fail(w, 403, "此设置需要完整管理员权限")
		return
	}
	if !analyticsReceiptVerified(ctx, tx, appcatalog.AnalyticsCollectionExclusionsVersion, appcatalog.AnalyticsAdvertisingVersion, appcatalog.AnalyticsSavedFunnelsVersion, appcatalog.AnalyticsDashboardVersion) {
		fail(w, 409, "请先在应用商店更新网站分析")
		return
	}
	site := r.PathValue("id")
	target := "global"
	var current analyticsExclusions
	if site == "" {
		current, err = readAnalyticsExclusions(ctx, tx)
	} else {
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sites s
			WHERE s.id=? AND s.status!='archived'
			  AND NOT EXISTS(SELECT 1 FROM site_archives a WHERE a.site_id=s.id))`, site).Scan(&active)
		if err == nil && !active {
			fail(w, 404, "网站不存在")
			return
		}
		if err == nil {
			current, err = readSiteAnalyticsExclusions(ctx, tx, site)
		}
		target = site
	}
	if err != nil {
		fail(w, 503, "暂时无法读取采集排除规则")
		return
	}
	if r.Method != http.MethodPut {
		send(w, 200, current)
		return
	}
	if err := in.normalize(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if current.Revision != in.Revision {
		fail(w, 409, "采集排除规则已变更，请重新读取后保存")
		return
	}
	in.Revision++
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > 65536 {
		fail(w, 400, "采集排除规则超过容量上限")
		return
	}
	if site == "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO analytics_exclusions(id,revision,rules_json) VALUES(1,?,?)
			ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,rules_json=excluded.rules_json`, in.Revision, string(raw))
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO analytics_site_exclusions(site_id,revision,rules_json) VALUES(?,?,?)
			ON CONFLICT(site_id) DO UPDATE SET revision=excluded.revision,rules_json=excluded.rules_json`, site, in.Revision, string(raw))
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'analytics.exclusions',?,'succeeded',?)", u.Username, target, Now())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 503, "暂时无法保存采集排除规则")
		return
	}
	send(w, 200, in)
}
