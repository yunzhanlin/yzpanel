//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalArchiveRestoreLoadedDomainsChecksGlobalIncludesPrivately(t *testing.T) {
	for _, name := range []string{"outside-primary", "outside-alias", "wildcard", "leading-dot", "suffix-wildcard", "case-insensitive", "regex", "dynamic", "malformed-marker", "missing-dump", "too-large", "own-present-before-restore", "own-missing-after-restore", "own-and-foreign", "own-only", "unrelated", "comments", "quoted-and-escaped"} {
		t.Run(name, func(t *testing.T) {
			s, site := archiveFixture(t, func(context.Context, string, ...string) (string, error) {
				return "", errors.New("unconfigured test command")
			})
			s.Config.NginxConf = filepath.Join(filepath.Dir(s.Config.ConfDir), "main.conf")
			site.Domain = "app.example.test"
			site.Settings.Domains = []string{"www.example.test"}
			own := false
			allowed := false
			body := "server { server_name other.test; }"
			switch name {
			case "outside-primary":
				body = "server { server_name app.example.test; }"
			case "outside-alias":
				body = "server { server_name www.example.test; }"
			case "wildcard":
				body = "server { server_name *.example.test; }"
			case "leading-dot":
				body = "server { server_name .example.test; }"
			case "suffix-wildcard":
				body = "server { server_name app.*; }"
			case "case-insensitive":
				body = "server { server_name APP.EXAMPLE.TEST; }"
			case "regex":
				body = "server { server_name ~^app.*$; }"
			case "dynamic":
				body = "server { server_name $hostname; }"
			case "own-present-before-restore":
				body = "server { server_name app.example.test; }"
			case "own-missing-after-restore":
				own = true
			case "own-and-foreign":
				own = true
				body = "server { server_name www.example.test; }"
			case "own-only":
				own = true
				allowed = true
			case "unrelated":
				allowed = true
			case "comments":
				body = "# server_name app.example.test;\nserver { server_name other.test; }"
				allowed = true
			case "quoted-and-escaped":
				body = "server { server_name \"app.example.test\"; }"
			}
			dump := "nginx: configuration file test is successful\n# configuration file /etc/nginx/conf.d/external.conf:\n" + body + "\n"
			if name == "own-only" || name == "own-and-foreign" || name == "own-present-before-restore" {
				dump += "# configuration file " + filepath.Join(s.Config.ConfDir, site.ID+".conf") + ":\nserver { server_name app.example.test www.example.test; }\n"
			}
			switch name {
			case "malformed-marker":
				dump = "# configuration file /etc/external.conf\n" + body
			case "missing-dump":
				dump = "nginx: test successful"
			case "too-large":
				dump = strings.Repeat("x", 2*1024*1024+1)
			}
			dump += "nginx: final configuration test is successful\n"
			calls := 0
			s.Config.Run = func(_ context.Context, bin string, args ...string) (string, error) {
				calls++
				if bin != s.Config.NginxBin || len(args) != 3 || args[0] != "-T" || args[1] != "-c" || args[2] != s.Config.NginxConf {
					t.Fatal("unexpected command", bin, args)
				}
				return dump, nil
			}
			err := s.archiveRestoreLoadedDomains(context.Background(), site, own)
			if (err == nil) != allowed || calls != 1 {
				t.Fatal("global conflict decision", name, err, calls)
			}
			if err != nil && (strings.Contains(err.Error(), "external.conf") || strings.Contains(err.Error(), "server {") || strings.Contains(err.Error(), "$hostname")) {
				t.Fatal("private configuration leaked in public error", err)
			}
		})
	}
}

func TestNormalArchiveRestoreGlobalNginxFailureDoesNotFallBackToManagedOnly(t *testing.T) {
	s, site := archiveFixture(t, func(context.Context, string, ...string) (string, error) {
		return "secret external configuration", errors.New("secret external configuration")
	})
	err := s.archiveRestoreLoadedDomains(context.Background(), core.Site{ID: site.ID, Domain: site.Domain}, false)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}
