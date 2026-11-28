//go:build linux

package executor

import (
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApacheSitesHonorIndependentOrderedIndexFiles(t *testing.T) {
	release, ok := runtimecatalog.Find("apache-2.4.68")
	if !ok {
		t.Fatal("missing reviewed Apache release")
	}
	sites := []core.Site{
		{ID: strings.Repeat("a", 32), Name: "first", Slug: "first", Domain: "first.example.test", PHPVersionID: "php-8.4.25", Status: "running", Settings: core.SiteSettings{WebServer: "apache", IndexFiles: []string{"home.html", "index.php"}}},
		{ID: strings.Repeat("b", 32), Name: "second", Slug: "second", Domain: "second.example.test", Status: "running", Settings: core.SiteSettings{WebServer: "apache", IndexFiles: []string{"start.htm", "home.html"}}},
	}
	root := t.TempDir()
	for _, site := range sites {
		if err := os.MkdirAll(filepath.Join(root, site.ID, "public"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	text, count, err := renderApacheSitesForRelease(release, sites, root)
	if err != nil || count != 2 {
		t.Fatal(count, err)
	}
	for _, site := range sites {
		start := strings.Index(text, "  ServerName "+site.Domain+"\n")
		if start < 0 {
			t.Fatal("missing virtual host", site.Domain)
		}
		end := strings.Index(text[start:], "</VirtualHost>")
		if end < 0 {
			t.Fatal("unclosed virtual host")
		}
		block := text[start : start+end]
		if !strings.Contains(block, "  DirectoryIndex "+strings.Join(site.Settings.IndexFiles, " ")+"\n") || strings.Count(block, "DirectoryIndex ") != 1 {
			t.Fatal("per-site ordered index settings lost", site.Domain, block)
		}
	}
}

func TestApacheSitesIndexDefaultsAndRejectsInvalidNames(t *testing.T) {
	release, _ := runtimecatalog.Find("apache-2.4.68")
	site := core.Site{ID: strings.Repeat("a", 32), Name: "default", Slug: "default", Domain: "default.example.test", Status: "running", Settings: core.SiteSettings{WebServer: "apache"}}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, site.ID, "public"), 0755); err != nil {
		t.Fatal(err)
	}
	text, count, err := renderApacheSitesForRelease(release, []core.Site{site}, root)
	if err != nil || count != 1 || !strings.Contains(text, "  DirectoryIndex index.html\n") {
		t.Fatal("missing default indexes", count, err, text)
	}
	for _, files := range [][]string{{"index.html\nRequire all granted"}, {"../index.html"}, {"home.html", "home.html"}} {
		site.Settings.IndexFiles = files
		if text, _, err := renderApacheSitesForRelease(release, []core.Site{site}, root); err == nil || text != "" {
			t.Fatal("invalid index settings accepted", files, err)
		}
	}
}

func TestApacheSitesNeverServeUnboundScriptsOrHiddenFiles(t *testing.T) {
	release, _ := runtimecatalog.Find("apache-2.4.68")
	for _, php := range []string{"", "php-8.4.25"} {
		t.Run("binding="+php, func(t *testing.T) {
			site := core.Site{ID: strings.Repeat("a", 32), Name: "scripts", Slug: "scripts", Domain: "scripts.example.test", Status: "running", PHPVersionID: php, Settings: core.SiteSettings{WebServer: "apache", IndexFiles: []string{"index.php", "home.html"}}}
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, site.ID, "public"), 0755); err != nil {
				t.Fatal(err)
			}
			text, _, err := renderApacheSitesForRelease(release, []core.Site{site}, root)
			if err != nil {
				t.Fatal(err)
			}
			guard := strings.Index(text, "  <FilesMatch \"(?i)\\.(php|phtml|phar)$\">")
			hidden := strings.Index(text, "  <FilesMatch \"^\\.\">")
			if guard < 0 || hidden <= guard || !strings.Contains(text, "<DirectoryMatch \"/\\.[^/]+(?:/|$)\">") || !strings.Contains(text, "  AcceptPathInfo Off\n") {
				t.Fatal("missing script/hidden-path authorization", text)
			}
			if php == "" {
				if !strings.Contains(text[guard:hidden], "    Require all denied\n") || strings.Contains(text, "SetHandler") || !strings.Contains(text, "  DirectoryIndex home.html\n") {
					t.Fatal("unbound scripts can reach the static handler", text)
				}
			} else if !strings.Contains(text[guard:hidden], "AuthMerging And\n    Require expr \"%{REQUEST_FILENAME} =~ m#\\.php$#\"") || !strings.Contains(text[guard:hidden], "SetHandler \"proxy:unix:/run/panel-php-") || !strings.Contains(text, "  DirectoryIndex index.php home.html\n") {
				t.Fatal("bound lowercase PHP handler lost or unsupported scripts allowed", text)
			}
		})
	}
}
