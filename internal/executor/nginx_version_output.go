package executor

import (
	"local/panel/internal/runtimecatalog"
	"strings"
)

func nginxConfigureFlags(r runtimecatalog.Release) []string {
	return []string{"--prefix=" + r.Prefix(), "--sbin-path=" + r.CLI(), "--conf-path=/etc/nginx/nginx.conf", "--pid-path=/run/nginx.pid", "--error-log-path=/var/log/nginx/error.log", "--http-log-path=/var/log/nginx/access.log", "--user=www-data", "--group=www-data", "--with-compat", "--with-http_ssl_module", "--with-http_v2_module", "--with-http_stub_status_module", "--with-http_realip_module", "--with-http_gzip_static_module", "--with-threads", "--with-stream", "--with-stream_ssl_module"}
}

func nginxVersionAndFlagsMatch(output, version string, flags []string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(output), "\n")
	if strings.TrimSpace(first) != "nginx version: nginx/"+version {
		return false
	}
	_, arguments, found := strings.Cut(output, "configure arguments:")
	if !found {
		return false
	}
	arguments, _, _ = strings.Cut(strings.TrimLeft(arguments, " \t"), "\n")
	tokens := map[string]bool{}
	for _, token := range strings.Fields(arguments) {
		tokens[strings.Trim(token, "\"'")] = true
	}
	for _, flag := range flags {
		if strings.HasPrefix(flag, "--with-") && !tokens[flag] {
			return false
		}
	}
	return true
}
