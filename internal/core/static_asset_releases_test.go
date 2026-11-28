package core

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func assetReleaseFixture(t *testing.T, parent, version, name string, content []byte) string {
	t.Helper()
	dir := filepath.Join(parent, version)
	assets := filepath.Join(dir, "web", "assets")
	if err := os.MkdirAll(assets, 0755); err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	g := gzip.NewWriter(&compressed)
	if _, err := g.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"RELEASE":                    []byte(fmt.Sprintf("PANEL_FORMAT=1\nPANEL_VERSION=%s\nPANEL_OS=linux\nPANEL_ARCH=amd64\n", version)),
		"web/assets/" + name:         content,
		"web/assets/" + name + ".gz": compressed.Bytes(),
		"web/index.html":             []byte("<!doctype html><title>current panel</title>"),
	}
	names := []string{}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0644); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var manifest strings.Builder
	for _, name := range names {
		fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256(files[name]), name)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(manifest.String()), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func assetRequest(t *testing.T, h http.Handler, method, path, encoding string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("Accept-Encoding", encoding)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRetainedPanelAssetsSurviveCurrentSwitchAndHonorEncodingAndHEAD(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "releases")
	old := []byte(strings.Repeat("export const oldPage=true;\n", 100))
	assetReleaseFixture(t, parent, "0.1.0-dev.1", "Settings-abcdefgh.js", old)
	current := assetReleaseFixture(t, parent, "0.1.0-dev.2", "index-12345678.js", []byte("export const newPage=true;"))
	link := filepath.Join(filepath.Dir(parent), "web")
	if err := os.Symlink(filepath.Join(current, "web"), link); err != nil {
		t.Fatal(err)
	}
	h := panelStaticHandler(link)
	for _, encoding := range []string{"", "gzip", "gzip;q=0"} {
		w := assetRequest(t, h, "GET", "/assets/Settings-abcdefgh.js", encoding)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || w.Header().Get("Vary") != "Accept-Encoding" {
			t.Fatal(w.Code, w.Header())
		}
		body := w.Body.Bytes()
		if encoding == "gzip" {
			if w.Header().Get("Content-Encoding") != "gzip" {
				t.Fatal(w.Header())
			}
			g, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			body, err = io.ReadAll(g)
			g.Close()
			if err != nil {
				t.Fatal(err)
			}
		} else if w.Header().Get("Content-Encoding") != "" {
			t.Fatal(w.Header())
		}
		if !bytes.Equal(body, old) {
			t.Fatal("old page received different component bytes")
		}
	}
	w := assetRequest(t, h, "HEAD", "/assets/Settings-abcdefgh.js", "")
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != fmt.Sprint(len(old)) {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	for _, path := range []string{"/", "/index.html", "/assets/unknown-abcdefgh.js"} {
		w := assetRequest(t, h, "GET", path, "")
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("HTML or missing resource cached as immutable", path, w.Header())
		}
	}
}

func TestRetainedPanelAssetRejectsTamperingSymlinksAndManifestDamage(t *testing.T) {
	for _, mode := range []string{"bytes-after-index", "file-link-after-index", "directory-link-after-index", "release-link-after-index", "world-write-after-index", "manifest-damage", "release-identity", "nested-name", "duplicate-manifest", "gzip-damage"} {
		t.Run(mode, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "releases")
			content := []byte("export const old=true;")
			name := "Settings-abcdefgh.js"
			old := assetReleaseFixture(t, parent, "0.1.0-dev.1", name, content)
			current := assetReleaseFixture(t, parent, "0.1.0-dev.2", "index-12345678.js", []byte("new"))
			path := filepath.Join(old, "web", "assets", name)
			manifest := filepath.Join(old, "SHA256SUMS")
			if mode == "manifest-damage" {
				os.WriteFile(manifest, []byte("damaged"), 0644)
			}
			if mode == "release-identity" {
				os.WriteFile(filepath.Join(old, "RELEASE"), []byte("different version"), 0644)
			}
			if mode == "duplicate-manifest" {
				b, _ := os.ReadFile(manifest)
				os.WriteFile(manifest, append(b, b...), 0644)
			}
			h := panelStaticHandler(filepath.Join(current, "web"))
			outside := filepath.Join(t.TempDir(), "foreign")
			os.WriteFile(outside, content, 0644)
			switch mode {
			case "bytes-after-index":
				os.WriteFile(path, []byte("changed"), 0644)
			case "file-link-after-index":
				os.Remove(path)
				os.Symlink(outside, path)
			case "directory-link-after-index":
				os.Rename(filepath.Join(old, "web", "assets"), filepath.Join(old, "web", "held"))
				os.Symlink(filepath.Join(old, "web", "held"), filepath.Join(old, "web", "assets"))
			case "release-link-after-index":
				os.Rename(old, old+"-held")
				os.Symlink(old+"-held", old)
			case "world-write-after-index":
				os.Chmod(path, 0666)
			case "gzip-damage":
				os.WriteFile(path+".gz", []byte("bad compressed bytes"), 0644)
			}
			url := "/assets/" + name
			if mode == "nested-name" {
				url = "/assets/nested/" + name
			}
			w := assetRequest(t, h, "GET", url, "gzip")
			if mode == "gzip-damage" {
				if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), content) || w.Header().Get("Content-Encoding") != "" {
					t.Fatal("invalid gzip served instead of verified plain file", w.Code, w.Header())
				}
			} else if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("untrusted or unretained component served", w.Code, w.Header(), w.Body.String())
			}
		})
	}
}

func TestRetainedPanelAssetsRejectNameCollisionAndExpireWhenReleaseRemoved(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "releases")
	name := "Settings-abcdefgh.js"
	old := assetReleaseFixture(t, parent, "0.1.0-dev.1", name, []byte("old"))
	current := assetReleaseFixture(t, parent, "0.1.0-dev.2", "index-12345678.js", []byte("new"))
	h := panelStaticHandler(filepath.Join(current, "web"))
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	w := assetRequest(t, h, "GET", "/assets/"+name, "")
	if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("removed release remained available or negative response cached", w.Code, w.Header())
	}
	assetReleaseFixture(t, parent, "0.1.0-dev.1", name, []byte("different"))
	assetReleaseFixture(t, parent, "0.1.0-dev.3", name, []byte("collision"))
	h = panelStaticHandler(filepath.Join(current, "web"))
	w = assetRequest(t, h, "GET", "/assets/"+name, "")
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("asset-name collision silently substituted different code", w.Code, w.Header())
	}
}

func TestRetainedPanelFontSurvivesSwitchWithMIMEHEADRangeAndTamperRejection(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "releases")
	name := "NotoSansSC-abcdefgh.woff2"
	content := []byte("wOF2-private-static-routing-fixture")
	old := assetReleaseFixture(t, parent, "0.1.0-dev.1", name, content)
	current := assetReleaseFixture(t, parent, "0.1.0-dev.2", "index-12345678.js", []byte("new"))
	h := panelStaticHandler(filepath.Join(current, "web"))
	w := assetRequest(t, h, "GET", "/assets/"+name, "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "font/woff2" || !bytes.Equal(w.Body.Bytes(), content) || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatal("old CSS cannot load its unchanged font", w.Code, w.Header())
	}
	w = assetRequest(t, h, "HEAD", "/assets/"+name, "")
	if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != fmt.Sprint(len(content)) {
		t.Fatal("font HEAD changed body or size", w.Code, w.Header())
	}
	r := httptest.NewRequest("GET", "/assets/"+name, nil)
	r.Header.Set("Range", "bytes=0-3")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusPartialContent || w.Body.String() != "wOF2" {
		t.Fatal("font range no longer supported", w.Code, w.Body.String())
	}
	if err := os.WriteFile(filepath.Join(old, "web", "assets", name), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	w = assetRequest(t, h, "GET", "/assets/"+name, "")
	if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("font served after its retained digest changed", w.Code, w.Header())
	}
}

func TestRetainedPanelFontRejectsSymlinkAndConflictingIdentity(t *testing.T) {
	for _, scenario := range []string{"symlink", "conflict"} {
		t.Run(scenario, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "releases")
			name := "Roboto-abcdefgh.woff2"
			old := assetReleaseFixture(t, parent, "0.1.0-dev.1", name, []byte("old"))
			current := assetReleaseFixture(t, parent, "0.1.0-dev.2", "index-12345678.js", []byte("new"))
			if scenario == "conflict" {
				assetReleaseFixture(t, parent, "0.1.0-dev.3", name, []byte("different"))
			}
			h := panelStaticHandler(filepath.Join(current, "web"))
			if scenario == "symlink" {
				nameInOld := filepath.Join(old, "web", "assets", name)
				outside := filepath.Join(t.TempDir(), "outside-font")
				if err := os.WriteFile(outside, []byte("old"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(nameInOld); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, nameInOld); err != nil {
					t.Fatal(err)
				}
			}
			w := assetRequest(t, h, "GET", "/assets/"+name, "")
			want := 404
			if scenario == "conflict" {
				want = 503
			}
			if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("untrusted retained font identity accepted", w.Code, w.Header())
			}
		})
	}
}
