//go:build linux

package executor

import (
	"slices"
	"testing"
)

func TestParseOpenLiteSpeedSitesMapsOnlyDirectVirtualHosts(t *testing.T) {
	raw := `# actual native text format
virtualHost Example{
  configFile conf/vhosts/Example/vhconf.conf
}
listener Default {
 address *:8088
 map Example app.example.test, *.example.test
 map Example APP.example.test
 map Included unknown.example.test
}
include conf/other.conf
`
	sites, partial, err := parseOpenLiteSpeedSites(raw)
	if err != nil || !partial || len(sites) != 1 {
		t.Fatalf("inventory = %+v partial=%t error=%v", sites, partial, err)
	}
	site := sites[0]
	if site.Name != "Example" || len(site.Bindings) != 1 || site.Bindings[0].Listener != "Default" ||
		!slices.Equal(site.Bindings[0].Domains, []string{"app.example.test", "*.example.test"}) {
		t.Fatalf("unexpected direct mapping: %+v", site)
	}
	for _, valid := range []string{site.file, "$SERVER_ROOT/" + site.file, "/usr/local/lsws/" + site.file} {
		if file, ok := openLiteSpeedVhostConfigPath(valid); !ok || file != "/usr/local/lsws/conf/vhosts/Example/vhconf.conf" {
			t.Fatalf("valid vhost path refused: %q", valid)
		}
	}
	for _, invalid := range []string{"conf/httpd_config.conf", "conf/vhosts/../other.conf", "/etc/system.conf", "conf/vhosts/A/B/C.conf"} {
		if _, ok := openLiteSpeedVhostConfigPath(invalid); ok {
			t.Fatalf("unexpected vhost configuration path %q", invalid)
		}
	}
	if _, _, err := parseOpenLiteSpeedSites(raw + "\nvirtualHost Example {\n}\n"); err == nil {
		t.Fatal("duplicate native vhost accepted")
	}
}

func TestParseOpenLiteSpeedRewriteChecksExplicitFlags(t *testing.T) {
	raw := "context / {\n rewrite {\n enable 0\n }\n}\nrewrite {\n enable 1\n autoLoadHtaccess 0\n rules <<<END\nRewriteRule ^/a{2}$ /index.php [L]\nEND\n}\n"
	rewrite, err := parseOpenLiteSpeedRewrite(raw)
	if err != nil || rewrite.Partial || rewrite.Enabled == nil || !*rewrite.Enabled ||
		rewrite.AutoLoadHtaccess == nil || *rewrite.AutoLoadHtaccess {
		t.Fatalf("rewrite = %+v error=%v", rewrite, err)
	}
	if got, err := parseOpenLiteSpeedRewrite(raw + "include conf/site.conf\n"); err != nil || !got.Partial || got.Enabled != nil {
		t.Fatalf("unexpected incomplete result: %+v, %v", got, err)
	}
}

func TestOpenLiteSpeedSelectedConfigPathUsesDeclaredFile(t *testing.T) {
	const config = "virtualHost Example {\n  configFile conf/vhosts/Example/custom.conf\n}\n" +
		"virtualHost Another {\n  configFile conf/vhosts/Another/vhconf.conf\n}\n"
	got, err := openLiteSpeedSelectedConfigPath(config, "Example")
	if err != nil || got != openLiteSpeedConfigRoot+"vhosts/Example/custom.conf" {
		t.Fatalf("declared file was not selected: %q %v", got, err)
	}
	if _, err := openLiteSpeedSelectedConfigPath(config, "example"); err == nil {
		t.Fatal("a different virtual host name was accepted")
	}
	const external = "virtualHost Example {\n  configFile conf/private.conf\n}\n"
	if _, err := openLiteSpeedSelectedConfigPath(external, "Example"); err == nil {
		t.Fatal("a file outside the virtual host configuration tree was accepted")
	}
}
