package core

import (
	"errors"
	"regexp"
	"strings"
)

type SiteTrafficLimits struct {
	Enabled    bool `json:"enabled"`
	Concurrent int  `json:"concurrent"`
	PerIP      int  `json:"per_ip"`
	RateKB     int  `json:"rate_kb"`
}
type SiteHotlink struct {
	Enabled    bool     `json:"enabled"`
	Extensions []string `json:"extensions"`
	Domains    []string `json:"domains"`
	AllowEmpty bool     `json:"allow_empty"`
	Status     int      `json:"status"`
}
type SiteCompression struct {
	Enabled  bool `json:"enabled"`
	Level    int  `json:"level"`
	MinBytes int  `json:"min_bytes"`
}
type SiteStaticCache struct {
	Enabled bool `json:"enabled"`
	Seconds int  `json:"seconds"`
}

var hotlinkExtension = regexp.MustCompile(`^[a-z0-9]{1,12}$`)
var deniedURLPath = regexp.MustCompile(`^/[A-Za-z0-9_.~/-]+$`)

func ValidateSiteControls(in SiteSettings) error {
	if v := in.TrafficLimits; v != nil {
		if v.Concurrent < 0 || v.Concurrent > 65535 || v.PerIP < 0 || v.PerIP > 65535 || v.RateKB < 0 || v.RateKB > 1048576 {
			return errors.New("流量限制超出允许范围")
		}
		if v.Enabled && (v.Concurrent < 1 || v.PerIP < 1 || v.PerIP > v.Concurrent || v.RateKB < 1) {
			return errors.New("并发数和速率须大于零，单 IP 并发不能超过总并发")
		}
	}
	if v := in.Hotlink; v != nil {
		if len(v.Extensions) > 24 || len(v.Domains) > 40 || (v.Enabled && len(v.Extensions) == 0) || (v.Status != 403 && v.Status != 404) {
			return errors.New("防盗链后缀最多 24 项，域名最多 40 项，响应仅允许 403 或 404")
		}
		seen := map[string]bool{}
		for _, ext := range v.Extensions {
			if !hotlinkExtension.MatchString(ext) || seen[ext] {
				return errors.New("防盗链后缀需为不重复的小写字母或数字")
			}
			seen[ext] = true
		}
		seen = map[string]bool{}
		for _, d := range v.Domains {
			host := strings.TrimPrefix(d, "*.")
			if !ValidDomain(host) || seen[d] {
				return errors.New("许可域名无效或重复")
			}
			seen[d] = true
		}
	}
	if len(in.DeniedPaths) > 40 {
		return errors.New("禁止路径最多 40 项")
	}
	seen := map[string]bool{}
	for _, p := range in.DeniedPaths {
		if len(p) > 256 || !deniedURLPath.MatchString(p) || strings.Contains(p, "//") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") || strings.Contains(p, "/./") || strings.HasSuffix(p, "/.") || strings.HasPrefix(p, "/__panel") || strings.HasPrefix(p, "/.well-known") || strings.HasPrefix(p, "/panel-check-") || seen[p] {
			return errors.New("禁止路径需以 / 开头，不含变量、查询、重复或保留路径")
		}
		seen[p] = true
	}
	if v := in.Compression; v != nil && (v.Level < 1 || v.Level > 9 || v.MinBytes < 256 || v.MinBytes > 1048576) {
		return errors.New("Gzip 等级需为 1–9，最小长度需为 256–1048576 字节")
	}
	if v := in.StaticCache; v != nil {
		if v.Seconds < 1 || v.Seconds > 31536000 {
			return errors.New("静态缓存时间需为 1–31536000 秒")
		}
		mode, server := in.Mode, in.WebServer
		if mode == "" {
			mode = "files"
		}
		if server == "" {
			server = "nginx"
		}
		if v.Enabled && (server != "nginx" || mode != "files") {
			return errors.New("静态缓存仅适用于 Nginx 网站文件模式")
		}
	}
	return nil
}
