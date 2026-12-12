//go:build linux

package executor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestPHPRuntimeInformationUsesOnlyExactVersionAndModules(t *testing.T) {
	release, ok := runtimecatalog.Find("php-8.4.25")
	if !ok {
		t.Fatal("fixture release unavailable")
	}
	version := "PHP 8.4.25 (fpm-fcgi) (built: redacted) (NTS)\nZend Engine v4.4.25"
	modules := "[PHP Modules]\nCore\nctype\n\n[Zend Modules]\nZend OPcache\n"
	got, err := decodePHPRuntimeInformation(release, version, modules)
	if err != nil || got.ThreadSafety != "NTS" || len(got.PHPModules) != 2 ||
		len(got.ZendModules) != 1 || got.ZendModules[0] != "Zend OPcache" {
		t.Fatal("exact built-in module information was lost", got, err)
	}
	for _, raw := range []string{
		strings.Replace(modules, "Core", "ENVIRONMENT=legacy", 1),
		strings.Replace(modules, "ctype", "Core", 1),
		"[PHP Modules]\nCore\n",
		"Warning: sample failed\n" + modules,
	} {
		if _, err := decodePHPRuntimeInformation(release, version, raw); err == nil {
			t.Fatal("incomplete or extraneous program output accepted")
		}
	}
	if _, err := decodePHPRuntimeInformation(release, strings.ReplaceAll(version, "fpm-fcgi", "cli"), modules); err == nil {
		t.Fatal("CLI output accepted as FPM")
	}
}

func TestPHPRuntimeInformationNativeReadOnly(t *testing.T) {
	id := os.Getenv("PANEL_QA_PHP_RUNTIME_INFORMATION")
	if id == "" {
		t.Skip("requires exact existing native PHP release in QA")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-php84existingx" || os.Geteuid() != 0 {
		t.Fatal("expected owned AMD64 QA guest")
	}
	release, ok := runtimecatalog.Find(id)
	if !ok || release.Family != "php" {
		t.Fatal("unknown native test release")
	}
	mux := http.NewServeMux()
	phpRuntimeInfoRoutes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/php/runtime/"+id+"/information", nil))
	var out core.PHPRuntimeInfo
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Valid(release) || out.Architecture != "amd64" {
		t.Fatal("native PHP-FPM failed observed information contract", w.Code, w.Body)
	}
	t.Logf("native PHP-FPM %s returned %d PHP and %d Zend modules", out.Version, len(out.PHPModules), len(out.ZendModules))
}
