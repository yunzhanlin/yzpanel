package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/version"
	"io"
	"local/panel/internal/appcatalog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
)

// The theme channel has its own pinned Ed25519 authority, independent of app packages.
var themePublicKey = "GeJcN3rJ7tM/liZGSMCXj8JlcXEYRFP6JgvqYDlUPe8="
var themeLock sync.Mutex

type themeRecord struct {
	Current  appcatalog.ThemeEnvelope
	Previous *appcatalog.ThemeEnvelope
}

var errTheme = errors.New("主题不可用，请检查目录、文件大小与完整性")

func themeClient() *appcatalog.Client {
	c := appcatalog.Default()
	{
		b, err := base64.StdEncoding.DecodeString(themePublicKey)
		if err != nil || len(b) != 32 {
			panic("invalid theme public key")
		}
		c.PublicKey = b
	}
	return c
}
func themeRead(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errTheme
	}
	return b, nil
}
func themeFile(dir, name string, limit int64) ([]byte, error) {
	d, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !d.IsDir() {
		return nil, errTheme
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errTheme
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	check, err := f.Stat()
	if err != nil || !os.SameFile(info, check) {
		return nil, errTheme
	}
	return themeRead(f, limit)
}
func themeFetch(ctx context.Context, c *appcatalog.Client, name string, limit int64) ([]byte, error) {
	base := os.Getenv("PANEL_THEME_FEED")
	if base == "" {
		base = appcatalog.DefaultBaseURL + "/dist/themes"
	}
	if filepath.IsAbs(base) {
		return themeFile(base, name, limit)
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errTheme
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.JoinPath(name).String(), nil)
	if err != nil {
		return nil, errTheme
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, errTheme
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errTheme
	}
	return themeRead(resp.Body, limit)
}
func themeCandidate(ctx context.Context, c *appcatalog.Client) (appcatalog.ThemeEnvelope, appcatalog.ThemePackage, error) {
	var e appcatalog.ThemeEnvelope
	var p appcatalog.ThemePackage
	var err error
	if e.Catalog, err = themeFetch(ctx, c, "themes-v1.json", 2048); err != nil {
		return e, p, errTheme
	}
	if e.Signature, err = themeFetch(ctx, c, "themes-v1.sig", 128); err != nil {
		return e, p, errTheme
	}
	t, err := c.ThemeCatalog(e)
	if err != nil {
		return e, p, err
	}
	if e.Package, err = themeFetch(ctx, c, "qingya-"+t.Version+".yztheme", appcatalog.ThemeLimit); err != nil {
		return e, p, errTheme
	}
	p, err = c.VerifyTheme(e)
	return e, p, err
}
func (a *Server) themeDir() string { return filepath.Join(a.Config.DataDir, "themes") }
func (a *Server) themeState(c *appcatalog.Client) (themeRecord, appcatalog.ThemePackage, error) {
	var r themeRecord
	var p appcatalog.ThemePackage
	b, err := themeFile(a.themeDir(), "qingya.json", 3*appcatalog.ThemeLimit)
	if errors.Is(err, os.ErrNotExist) {
		return r, p, nil
	}
	if err != nil || json.Unmarshal(b, &r) != nil {
		return r, p, errTheme
	}
	p, err = c.VerifyTheme(r.Current)
	return r, p, err
}
func (a *Server) saveTheme(r themeRecord, remove bool) error {
	dir := a.themeDir()
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errTheme
	}
	path := filepath.Join(dir, "qingya.json")
	if remove {
		return os.Remove(path)
	}
	f, err := os.CreateTemp(dir, ".stage-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (a *Server) themeRoutes(m *http.ServeMux) {
	// Pre-login exposes only verified, finite core rendering options.
	m.HandleFunc("GET /api/appearance/mist.jpg", func(w http.ResponseWriter, r *http.Request) {
		_, p, e := a.themeState(themeClient())
		if e != nil || p.Artwork == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(p.Artwork.Bytes)
	})
	m.HandleFunc("GET /api/appearance", func(w http.ResponseWriter, r *http.Request) {
		_, p, err := a.themeState(themeClient())
		if err != nil || p.ID == "" {
			send(w, 200, map[string]string{"id": "classic"})
			return
		}
		send(w, 200, map[string]any{"id": p.ID, "version": p.Version, "tokens": p.Resources[0].Data})
	})
	m.HandleFunc("GET /api/themes", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		c := themeClient()
		out := map[string]any{}
		if r.URL.Query().Get("market") == "1" {
			_, candidate, err := themeCandidate(r.Context(), c)
			if err != nil {
				out["error"] = err.Error()
			} else {
				out["candidate"] = candidate.Version
			}
		}
		state, p, err := a.themeState(c)
		if err != nil {
			out["broken"] = true
		} else if p.ID != "" {
			out["installed"] = p.Version
			if state.Previous != nil {
				if old, e := c.VerifyTheme(*state.Previous); e == nil {
					out["previous"] = old.Version
				}
			}
		}
		send(w, 200, out)
	}))
	m.HandleFunc("POST /api/themes/qingya", a.authorize(a.changeTheme))
}
func (a *Server) changeTheme(w http.ResponseWriter, r *http.Request, u identity) {
	var in struct {
		Action   string `json:"action"`
		Expected string `json:"expected"`
		Version  string `json:"version"`
	}
	if !decode(w, r, &in) {
		return
	}
	switch in.Action {
	case "install", "update", "rollback", "uninstall":
	default:
		fail(w, 400, "操作无效")
		return
	}
	action := "theme." + in.Action
	result := "failed"
	target := "qingya"
	defer func() { _ = a.Store.Audit(u.Username, action, target, result) }()
	permitted := func() bool {
		access, e := a.Store.UserAccess(u.ID)
		return e == nil && fullAdministrator(access) && len(access.SiteIDs) == 0
	}
	if !permitted() {
		fail(w, 403, "仅完整主机管理员可管理主题")
		return
	}
	c := themeClient()
	var next appcatalog.ThemeEnvelope
	var p appcatalog.ThemePackage
	var err error
	if in.Action == "install" || in.Action == "update" {
		next, p, err = themeCandidate(r.Context(), c)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		if in.Version != p.Version {
			fail(w, 409, "目录已更新，请重新预览")
			return
		}
	}
	themeLock.Lock()
	defer themeLock.Unlock()
	state, current, readErr := a.themeState(c)
	if readErr != nil && in.Action != "uninstall" {
		fail(w, 409, "已安装主题损坏，请先卸载")
		return
	}
	if current.Version != in.Expected {
		fail(w, 409, "安装状态已改变，请刷新")
		return
	}
	switch in.Action {
	case "install":
		if current.ID != "" {
			fail(w, 409, "主题已安装")
			return
		}
		state = themeRecord{Current: next}
	case "update":
		if current.ID == "" || version.Compare("go"+p.Version, "go"+current.Version) <= 0 {
			fail(w, 409, "没有更高版本")
			return
		}
		old := state.Current
		state = themeRecord{Current: next, Previous: &old}
	case "rollback":
		if state.Previous == nil {
			fail(w, 409, "没有上一版本")
			return
		}
		p, err = c.VerifyTheme(*state.Previous)
		if err != nil || in.Version != p.Version {
			fail(w, 409, "上一版本不可用")
			return
		}
		state = themeRecord{Current: *state.Previous}
	case "uninstall":
		if current.ID == "" && readErr == nil {
			fail(w, 409, "尚未安装")
			return
		}
	}
	target += "@" + current.Version + "→" + p.Version
	if !permitted() {
		fail(w, 403, "权限已改变")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	if a.Store.Audit(u.Username, action, target, "pending") != nil || a.saveTheme(state, in.Action == "uninstall") != nil {
		fail(w, 500, "主题写入失败，未切换")
		return
	}
	result = "success"
	send(w, 200, map[string]string{"installed": p.Version})
}
