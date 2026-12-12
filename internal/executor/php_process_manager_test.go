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

func TestPHPDynamicSpareSizesFollowSiteSettingsAndKeepLegacyDefault(t *testing.T) {
	options := core.DefaultPHPSettings()
	options.ProcessManager = "dynamic"
	options.MaxChildren = 6
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.5.13", Settings: core.SiteSettings{PHP: &options}}
	dir := "/srv/panel/sites/" + site.ID
	legacyID, legacyConfig := core.PHPInstanceID(site), phpPoolConfiguration(site, dir)
	options.DynamicSpare = &core.PHPDynamicSpareSettings{StartServers: 3, MinSpareServers: 2, MaxSpareServers: 4}
	if err := core.ValidatePHPSettings(&options); err != nil {
		t.Fatal(err)
	}
	actual := phpPoolConfiguration(site, dir)
	if core.PHPInstanceID(site) == legacyID || !strings.Contains(actual,
		"pm.max_children = 6\npm.start_servers = 3\npm.min_spare_servers = 2\npm.max_spare_servers = 4\n") {
		t.Fatal("custom dynamic pool was not rendered as a separate binding")
	}
	for _, sizes := range []core.PHPDynamicSpareSettings{
		{StartServers: 3, MinSpareServers: 4, MaxSpareServers: 4},
		{StartServers: 3, MinSpareServers: 2, MaxSpareServers: 7},
		{StartServers: 3, MinSpareServers: 0, MaxSpareServers: 4},
		{StartServers: 4, MinSpareServers: 2, MaxSpareServers: 3},
	} {
		options.DynamicSpare = &sizes
		if core.ValidatePHPSettings(&options) == nil {
			t.Fatalf("accepted inconsistent PHP pool capacities: %#v", sizes)
		}
	}
	options.ProcessManager = "ondemand"
	options.DynamicSpare = &core.PHPDynamicSpareSettings{StartServers: 1, MinSpareServers: 1, MaxSpareServers: 1}
	if core.ValidatePHPSettings(&options) == nil {
		t.Fatal("accepted dormant dynamic limits in ondemand mode")
	}
	options.ProcessManager, options.DynamicSpare = "dynamic", nil
	if core.PHPInstanceID(site) != legacyID || phpPoolConfiguration(site, dir) != legacyConfig {
		t.Fatal("default dynamic configuration changed after clearing custom tuning")
	}
}
