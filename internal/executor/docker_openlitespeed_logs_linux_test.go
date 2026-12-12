//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenLiteSpeedVhostLogScopeRequiresIndependentRootAndExplicitLogging(t *testing.T) {
	const main = "virtualHost Example {\n  vhRoot /var/www/vhosts/cloudstack/\n}\n"
	const vendorTemplate = "vhTemplate centralConfigLog {\n  templateFile conf/templates/ccl.conf\n  listeners Default\n"
	root, err := openLiteSpeedSiteLogRoot(main+vendorTemplate+"}\n", "Example")
	if err != nil || root != "/var/www/vhosts/cloudstack" {
		t.Fatalf("native vhost root: %q %v", root, err)
	}
	if _, err := openLiteSpeedSiteLogRoot(main+"virtualHost Other {\n  vhRoot /var/www/vhosts/cloudstack\n}\n", "Example"); err == nil {
		t.Fatal("accepted a shared site root")
	}
	if _, err := openLiteSpeedSiteLogRoot(main+vendorTemplate+
		"  member Another {\n    vhRoot /var/www/vhosts/cloudstack\n  }\n}\n", "Example"); err == nil {
		t.Fatal("accepted an unverified member override")
	}
	const server = main + vendorTemplate + "  member localhost {\n    vhDomain localhost, *\n  }\n}\n"
	for _, candidate := range []struct {
		root string
		ok   bool
	}{{"/var/www/vhosts/$VH_NAME/", true}, {"/var/www/vhosts/cloudstack", false}, {"/var/www/other", false}} {
		mapping := verifyOpenLiteSpeedTemplateMapping(server, "Example", openLiteSpeedConfigRoot+"vhosts/Example/vhconf.conf",
			func(string) (string, error) {
				return "configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf\nvhRoot " + candidate.root + "\n", nil
			}, func(raw string, members []string) bool {
				return openLiteSpeedTemplateLogRootsDistinct(raw, root, members)
			})
		if (mapping == nil) != candidate.ok {
			t.Fatalf("incorrect vhost log template decision for %q: %v", candidate.root, mapping)
		}
	}
	config := "accessLog $VH_ROOT/logs/access.log{\n  useServer 0\n}\n" +
		"errorlog $VH_ROOT/logs/error.log{\n  useServer 1\n}\n"
	name, state, err := openLiteSpeedLogPath(config, root, "access")
	if err != nil || name != "cloudstack/logs/access.log" || state != "ready" {
		t.Fatalf("native access log: %q %q %v", name, state, err)
	}
	name, state, err = openLiteSpeedLogPath(config, root, "error")
	if err != nil || name != "" || state != "inherited" {
		t.Fatalf("inherited error log: %q %q %v", name, state, err)
	}
	if _, _, err := openLiteSpeedLogPath(config+"accessLog $VH_ROOT/logs/other.log {\n useServer 0\n}\n", root, "access"); err == nil {
		t.Fatal("accepted ambiguous native access logs")
	}
}

func TestOpenLiteSpeedVhostLogBoundedTailReadsOnlyOrdinaryFiles(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "website", "logs")
	if err := os.MkdirAll(logs, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(logs, "access.log")
	if err := os.WriteFile(source, []byte(strings.Repeat("entry\n", 7000)+"last request\n"), 0600); err != nil {
		t.Fatal(err)
	}
	volume, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer volume.Close()
	content, truncated, missing, err := openLiteSpeedReadLogTail(volume, "website/logs/access.log")
	if err != nil || missing || !truncated || !strings.HasPrefix(content, "entry\n") || !strings.HasSuffix(content, "last request\n") ||
		len(content) > 32<<10 {
		t.Fatalf("bounded regular tail incorrect: size=%d truncated=%v missing=%v error=%v", len(content), truncated, missing, err)
	}
	if _, _, missing, err := openLiteSpeedReadLogTail(volume, "website/logs/error.log"); err != nil || !missing {
		t.Fatalf("pending error log misreported: missing=%v error=%v", missing, err)
	}
	if err := os.Symlink("access.log", filepath.Join(logs, "link.log")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openLiteSpeedReadLogTail(volume, "website/logs/link.log"); err == nil {
		t.Fatal("log reader followed a symbolic link")
	}
}
