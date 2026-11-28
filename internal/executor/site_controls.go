package executor

import (
	"fmt"
	"local/panel/internal/core"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

func setSiteProbeReferer(request *http.Request, site core.Site) {
	if site.Settings.Hotlink == nil || !site.Settings.Hotlink.Enabled {
		return
	}
	scheme := "http"
	if site.Settings.TLS != nil {
		scheme = "https"
	}
	request.Header.Set("Referer", scheme+"://"+site.Domain+"/")
}

func finishSiteControls(site core.Site, config string) string {
	// Keep the ownership header as the first line for WAF, archive and
	// recovery readers. HTTP-scope declarations precede the first server only.
	return strings.Replace(config, "\nserver {\n", "\n"+siteControlsHTTP(site)+"server {\n", 1)
}

// These declarations are emitted once at http scope, before any HTTP/TLS
// server. A site owns both keys; aliases and listeners share the same limits.
func siteControlsHTTP(site core.Site) string {
	var out strings.Builder
	if v := site.Settings.TrafficLimits; v != nil && v.Enabled {
		fmt.Fprintf(&out, "limit_conn_zone $server_name zone=panel_site_%s_all:64k;\nlimit_conn_zone $binary_remote_addr zone=panel_site_%s_ip:64k;\n", site.ID, site.ID)
	}
	if v := site.Settings.StaticCache; v != nil && v.Enabled {
		// Only actual local static responses are cacheable. FastCGI/proxy results,
		// authenticated requests and rewritten application routes are excluded.
		fmt.Fprintf(&out, "map \"$uri|$upstream_status|$http_authorization\" $p_%s_c {\n  default off;\n  %s %ds;\n}\n", site.ID, strconv.Quote(`~*\.(?:avif|bmp|css|eot|gif|ico|jpeg|jpg|js|mjs|otf|png|svg|ttf|webp|woff|woff2)\|\|$`), v.Seconds)
	}
	return out.String()
}
func siteControlsServer(site core.Site) string {
	var out strings.Builder
	if v := site.Settings.TrafficLimits; v != nil && v.Enabled {
		fmt.Fprintf(&out, "  limit_conn panel_site_%s_all %d;\n  limit_conn panel_site_%s_ip %d;\n  limit_conn_status 429;\n  limit_rate %dk;\n", site.ID, v.Concurrent, site.ID, v.PerIP, v.RateKB)
	}
	for _, path := range site.Settings.DeniedPaths {
		pattern := "^" + regexp.QuoteMeta(strings.TrimSuffix(path, "/")) + "(?:/|$)"
		fmt.Fprintf(&out, "  if ($uri ~ %s) { return 403; }\n", strconv.Quote(pattern))
	}
	if v := site.Settings.Hotlink; v != nil && v.Enabled {
		out.WriteString("  valid_referers ")
		if v.AllowEmpty {
			out.WriteString("none ")
		}
		out.WriteString("server_names")
		for _, d := range v.Domains {
			out.WriteString(" " + d)
		}
		out.WriteString(";\n")
		fmt.Fprintf(&out, "  set $panel_hotlink_denied \"\";\n  if ($uri ~* %s) { set $panel_hotlink_denied $invalid_referer; }\n", strconv.Quote(`\.(?:`+strings.Join(v.Extensions, "|")+`)$`))
		if v.AllowEmpty {
			out.WriteString("  if ($http_referer = \"\") { set $panel_hotlink_denied \"\"; }\n")
		}
		fmt.Fprintf(&out, "  if ($panel_hotlink_denied = 1) { return %d; }\n", v.Status)
	}
	if v := site.Settings.Compression; v != nil {
		if v.Enabled {
			fmt.Fprintf(&out, "  gzip on;\n  gzip_vary on;\n  gzip_comp_level %d;\n  gzip_min_length %d;\n  gzip_types text/plain text/css text/javascript application/javascript application/json application/xml image/svg+xml;\n", v.Level, v.MinBytes)
		} else {
			out.WriteString("  gzip off;\n")
		}
	}
	if v := site.Settings.StaticCache; v != nil && v.Enabled {
		fmt.Fprintf(&out, "  expires $p_%s_c;\n", site.ID)
	}
	return out.String()
}
