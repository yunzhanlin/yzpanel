//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestApacheSiteRollbackKeepsOriginalError(t *testing.T) {
	if _, err := apacheRelease(); err != nil {
		t.Skip("requires an installed Apache runtime")
	}
	for _, stage := range []string{"-t", "enable", "restart"} {
		t.Run(stage, func(t *testing.T) {
			root := t.TempDir()
			site := core.Site{ID: core.ID(), Domain: "rollback.localhost", Status: "running", Settings: core.SiteSettings{WebServer: "apache"}}
			sites := filepath.Join(root, "sites")
			if err := os.MkdirAll(filepath.Join(sites, site.ID, "public"), 0755); err != nil {
				t.Fatal(err)
			}
			sentinel := errors.New("test failure")
			cfg := filepath.Join(root, "apache/httpd.conf")
			s := New(Config{SystemRoot: root, SitesDir: sites, ApacheSiteConfig: cfg, SecurityDir: filepath.Join(root, "security"), Run: func(_ context.Context, _ string, args ...string) (string, error) {
				if len(args) > 0 && args[0] == stage {
					return "", sentinel
				}
				return "", nil
			}})
			_, err := s.applyApacheSites(t.Context(), []core.Site{site}, func(string) {})
			if !errors.Is(err, sentinel) {
				t.Fatalf("lost %s failure: %v", stage, err)
			}
			if _, err := os.Lstat(cfg); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected configuration after rollback: %v", err)
			}
		})
	}
}
