//go:build linux

package executor

import (
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"path/filepath"
	"strconv"
	"strings"
)

// Render checked site settings independently of the installed runtime. The Linux
// caller first verifies the reviewed Apache installation before applying it.
func renderApacheSitesForRelease(r runtimecatalog.Release, sites []core.Site, sitesDir string) (string, int, error) {
	return renderApacheSitesWithRoot(r, sites, sitesDir, websiteRoot)
}

// Normal publication checks the live directory tree. Durable recovery may
// verify the same deterministic configuration while its known directory is
// still in the private archive; its caller separately checks that location.
func renderApacheSitesWithRoot(r runtimecatalog.Release, sites []core.Site, sitesDir string, resolveRoot func(core.Site, string) (string, error)) (string, int, error) {
	modules := []string{"mpm_event", "authz_core", "authz_host", "unixd", "log_config", "mime", "dir", "env", "setenvif", "headers", "rewrite", "proxy", "proxy_fcgi"}
	var out strings.Builder
	fmt.Fprintf(&out, "# managed by panel\nServerRoot %s\nPidFile /run/panel-apache.pid\nListen 127.0.0.1:19080\nServerName 127.0.0.1\nUser www-data\nGroup www-data\nErrorLog /var/log/apache2/panel-error.log\nLogLevel warn\nLogFormat \"%%h %%l %%u %%t \\\"%%r\\\" %%>s %%b\" combined\n", strconv.Quote(r.Prefix()))
	for _, module := range modules {
		name := module + "_module"
		if module == "mpm_event" {
			name = "mpm_event_module"
		}
		fmt.Fprintf(&out, "LoadModule %s %s\n", name, strconv.Quote(filepath.Join(r.Prefix(), "modules/mod_"+module+".so")))
	}
	out.WriteString("TypesConfig /etc/mime.types\n<Directory />\n  AllowOverride None\n  Require all denied\n</Directory>\n")
	out.WriteString(apacheDefaultDenyVirtualHost)
	count := 0
	for _, site := range sites {
		settings := core.DefaultSiteSettings(site.Settings)
		if site.Status == "stopped" || settings.WebServer != "apache" {
			continue
		}
		if e := core.ValidateSiteSettings(settings, site.Domain, site.PHPVersionID); e != nil {
			return "", 0, e
		}
		public := filepath.Join(sitesDir, site.ID, "public")
		root, er := resolveRoot(site, public)
		if er != nil {
			return "", 0, er
		}
		domains := append([]string{site.Domain}, settings.Domains...)
		fmt.Fprintf(&out, "<VirtualHost 127.0.0.1:19080>\n  ServerName %s\n", site.Domain)
		fmt.Fprintf(&out, "  DirectoryIndex %s\n  AcceptPathInfo Off\n", strings.Join(siteIndexFiles(site), " "))
		fmt.Fprintf(&out, "  SetEnvIfExpr \"true\" PANEL_AW_SITE=%s\n", site.ID)
		out.WriteString("  " + apacheWAFInclude)
		if len(domains) > 1 {
			fmt.Fprintf(&out, "  ServerAlias %s\n", strings.Join(domains[1:], " "))
		}
		fmt.Fprintf(&out, "  DocumentRoot %s\n  ErrorLog /var/log/apache2/panel-%s.error.log\n  CustomLog /var/log/apache2/panel-%s.access.log combined\n  <Directory %s>\n    Options -Indexes -FollowSymLinks\n    AllowOverride None\n    Require all granted\n", strconv.Quote(root), site.ID, site.ID, strconv.Quote(root))
		if settings.Rewrite != "none" {
			out.WriteString("    RewriteEngine On\n")
			switch settings.Rewrite {
			case "spa":
				out.WriteString("    RewriteCond %{REQUEST_FILENAME} !-f\n    RewriteCond %{REQUEST_FILENAME} !-d\n    RewriteRule ^ index.html [L]\n")
			case "wordpress":
				out.WriteString("    RewriteCond %{REQUEST_FILENAME} !-f\n    RewriteCond %{REQUEST_FILENAME} !-d\n    RewriteRule ^ index.php [L,QSA]\n")
			case "thinkphp":
				out.WriteString("    RewriteCond %{REQUEST_FILENAME} !-f\n    RewriteCond %{REQUEST_FILENAME} !-d\n    RewriteRule ^ index.php?s=$0 [L,QSA]\n")
			case "custom":
				for _, rule := range settings.Rules {
					pattern := strings.TrimPrefix(rule.Pattern, "^/")
					flag := "L"
					if strings.Contains(rule.Replacement, "$args") || strings.Contains(rule.Replacement, "$query_string") {
						flag += ",QSA"
					}
					fmt.Fprintf(&out, "    RewriteRule %s %s [%s]\n", pattern, strings.ReplaceAll(rule.Replacement, "$args", ""), flag)
				}
			}
		}
		out.WriteString("  </Directory>\n  <FilesMatch \"(?i)\\.(php|phtml|phar)$\">\n")
		if site.PHPVersionID == "" {
			out.WriteString("    Require all denied\n")
		} else {
			// Only lowercase .php has an FPM handler. Other script extensions
			// must never fall through to Apache's static-file handler. Apache
			// evaluates DirectoryMatch before FilesMatch regardless of textual
			// order, so retain its hidden-directory denial when authorizing PHP.
			out.WriteString("    AuthMerging And\n    Require expr \"%{REQUEST_FILENAME} =~ m#\\.php$#\"\n")
		}
		out.WriteString("  </FilesMatch>\n")
		if site.PHPVersionID != "" {
			fmt.Fprintf(&out, "  <FilesMatch \"\\.php$\">\n    SetHandler \"proxy:unix:%s|fcgi://localhost/\"\n  </FilesMatch>\n", poolSocket(site))
		}
		// FilesMatch sections follow each other in textual order. Hidden
		// basenames deny after the handler, while AuthMerging above preserves
		// the separately evaluated hidden-directory denial.
		out.WriteString("  <FilesMatch \"^\\.\">\n    Require all denied\n  </FilesMatch>\n  <DirectoryMatch \"/\\.[^/]+(?:/|$)\">\n    Require all denied\n  </DirectoryMatch>\n")
		out.WriteString("</VirtualHost>\n")
		count++
	}
	return out.String(), count, nil
}
