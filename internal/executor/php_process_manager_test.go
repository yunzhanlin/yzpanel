package executor

import (
	"local/panel/internal/core"
	"strconv"
	"strings"
	"testing"
)

func TestPHPDynamicPoolKeepsSpareAndConcurrencyAtAllAllowedBounds(t *testing.T) {
	for _, max := range []int{1, 3, 32} {
		t.Run(strconv.Itoa(max), func(t *testing.T) {
			settings := core.DefaultPHPSettings()
			settings.ProcessManager = "dynamic"
			settings.MaxChildren = max
			site := core.Site{ID: core.ID(), PHPVersionID: "php-8.5.10", Settings: core.DefaultSiteSettings(core.SiteSettings{PHP: &settings})}
			config := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
			for _, directive := range []string{"pm = dynamic\n", "pm.max_children = " + strconv.Itoa(max) + "\n", "pm.start_servers = 1\n", "pm.min_spare_servers = 1\n", "pm.max_spare_servers = 1\n", "pm.max_requests = 500\n", "listen = /run/panel-php-" + core.PHPInstanceID(site) + "/fpm.sock\n", "security.limit_extensions = .php\n"} {
				if !strings.Contains(config, directive) {
					t.Fatal("missing bound/isolation directive", directive)
				}
			}
			if strings.Contains(config, "process_idle_timeout") || strings.Contains(config, "pm = ondemand") {
				t.Fatal("dynamic configuration retained zero-worker idle-exit settings")
			}
			settings.ProcessManager = ""
			legacy := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
			if !strings.Contains(legacy, "pm = ondemand\npm.max_children = "+strconv.Itoa(max)+"\npm.process_idle_timeout = 10s\n") || strings.Contains(legacy, "spare_servers") {
				t.Fatal("legacy pool policy changed")
			}
		})
	}
}
