package core

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"local/panel/internal/appcatalog"
	"os"
	"path/filepath"
	"testing"
)

func TestThemeLifecycleHTTP(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	before := themePublicKey
	defer func() { themePublicKey = before }()
	themePublicKey = base64.StdEncoding.EncodeToString(pub)
	dir := t.TempDir()
	t.Setenv("PANEL_THEME_FEED", dir)
	store := testStore(t)
	admin := accessUser(t, store, "style-admin", "admin", nil)
	limited := accessUser(t, store, "store-admin", "admin", []string{"runtimes"})
	srv, request, login := diskHostHTTPServer(t, store)
	srv.Config.DataDir = t.TempDir()
	c, csrf := login(admin.Username)
	l, lcsrf := login(limited.Username)
	write := func(name string, b []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	raw := func(v any) []byte { b, _ := json.Marshal(v); return b }
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	feed := func(v string) {
		tokens := appcatalog.ThemeTokens{Layout: "airy", Accent: "jade", Icons: "outline", Login: "plain", Typography: "sans"}
		p := raw(appcatalog.ThemePackage{ID: "qingya", Version: v, Author: "YZPanel", Min: 1, Max: 1, Resources: []appcatalog.ThemeResource{{Path: "tokens.json", Type: "tokens", SHA: digest(raw(tokens)), Data: tokens}}})
		b := raw(appcatalog.ThemeEntry{Schema: 1, ID: "qingya", Version: v, SHA: digest(p)})
		write("themes-v1.json", b)
		write("themes-v1.sig", []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))))
		write("qingya-"+v+".yztheme", p)
	}
	path := "/api/themes/qingya"
	post := func(op, expected, v string, code int) {
		t.Helper()
		w := request("POST", path, fmt.Sprintf(`{"action":%q,"expected":%q,"version":%q}`, op, expected, v), c, csrf)
		if w.Code != code {
			t.Fatalf("%s: %d %s", op, w.Code, w.Body.String())
		}
	}
	feed("1.0.0")
	if request("POST", path, `{"action":"install"}`, l, lcsrf).Code != 403 || request("POST", path, `{"action":"install"}`, c, "").Code != 403 {
		t.Fatal("permissions")
	}
	post("install", "", "1.0.0", 200)
	post("install", "1.0.0", "1.0.0", 409)
	feed("1.0.1")
	write("qingya-1.0.1.yztheme", []byte("bad"))
	post("update", "1.0.0", "1.0.1", 422)
	feed("1.0.1")
	write("themes-v1.sig", []byte("invalid"))
	post("update", "1.0.0", "1.0.1", 422)
	if err := os.Symlink("qingya-1.0.0.yztheme", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, e := themeFile(dir, "link", 16384); e == nil {
		t.Fatal("symlink")
	}
	feed("1.0.1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t.Setenv("PANEL_THEME_FEED", "https://invalid.example")
	if _, _, err := themeCandidate(ctx, themeClient()); err == nil {
		t.Fatal("offline feed")
	}
	t.Setenv("PANEL_THEME_FEED", dir)
	if e := os.WriteFile(filepath.Join(srv.themeDir(), ".stage-interrupted"), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, installed, e := srv.themeState(themeClient()); e != nil || installed.Version != "1.0.0" {
		t.Fatal("previous version lost")
	}
	post("update", "1.0.0", "1.0.1", 200)
	post("rollback", "1.0.1", "1.0.0", 200)
	post("uninstall", "1.0.0", "", 200)
	post("install", "", "1.0.1", 200)
	if err := os.WriteFile(filepath.Join(srv.themeDir(), "qingya.json"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", "/api/appearance", "", c, ""); w.Body.String() != "{\"id\":\"classic\"}\n" {
		t.Fatal(w.Body.String())
	}
	post("uninstall", "", "", 200)
	var n int
	if err := store.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE action LIKE 'theme.%' AND result='success'").Scan(&n); err != nil || n != 6 {
		t.Fatal("audit", n, err)
	}
}

func TestScheduleThemePreview(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "schedule-preview", "admin", []string{"schedules"})
	_, request, login := diskHostHTTPServer(t, store)
	c, csrf := login(admin.Username)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"timezone":"Asia/Shanghai","schedule_type":"daily","hour":2,"minute":30}`, 200},
		{`{"timezone":"UTC","schedule_type":"monthly","day_of_month":31,"hour":3,"minute":59}`, 200},
		{`{"timezone":"UTC","schedule_type":"daily","hour":25}`, 400},
		{`{"timezone":"UTC","schedule_type":"daily","script":"not accepted"}`, 400},
	} {
		w := request("POST", "/api/schedules/preview", tc.body, c, csrf)
		if w.Code != tc.status {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
}
