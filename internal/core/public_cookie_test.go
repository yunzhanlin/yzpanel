package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicHTTPOnlyServesNoticeAndHealth(t *testing.T) {
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("<html>panel-spa</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(testStore(t), Config{DataDir: t.TempDir(), WebDir: web, Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path, content string
		status                int
	}{
		{"GET", "/", "HTTPS 或 SSH 隧道", 200},
		{"HEAD", "/", "", 200},
		{"GET", "/api/health", `"status":"ok"`, 200},
		{"GET", "/api/bootstrap", "", 403},
		{"POST", "/api/bootstrap", "", 403},
		{"POST", "/api/login", "", 403},
		{"GET", "/api/me", "", 403},
		{"POST", "/api/logout", "", 403},
		{"GET", "/assets/index.js", "", 403},
	} {
		r := httptest.NewRequest(test.method, "http://192.0.2.10:27727"+test.path, nil)
		r.Header.Set("X-Panel-Connection", "public-http")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != test.status || !strings.Contains(w.Body.String(), test.content) ||
			w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d, %v, %s", test.method, test.path, w.Code, w.Header(), w.Body.String())
		}
	}
	for _, base := range []string{"http://127.0.0.1:19100", "https://panel.example.test"} {
		r := httptest.NewRequest(http.MethodGet, base+"/", nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "panel-spa") {
			t.Fatalf("management entry %s: %d %s", base, w.Code, w.Body.String())
		}
	}
}
