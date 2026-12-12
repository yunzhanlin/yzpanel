package appcatalog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// This separate v1 channel has one entry. Packages are canonical JSON, never
// extracted archives. Tokens select core-owned presets, never CSS or URLs.
type ThemeEntry struct {
	Schema  int    `json:"schema"`
	ID      string `json:"id"`
	Version string `json:"version"`
	SHA     string `json:"sha256"`
}
type ThemeTokens struct {
	Layout     string `json:"layout"`
	Accent     string `json:"accent"`
	Icons      string `json:"icons"`
	Login      string `json:"login"`
	Typography string `json:"typography"`
}
type ThemeResource struct {
	Path string      `json:"path"`
	Type string      `json:"type"`
	SHA  string      `json:"sha256"`
	Data ThemeTokens `json:"data"`
}

const ThemeLimit = 320 << 10

// Pre-login accepts only the reviewed image. Its dimensions and pixels are
// fixed by the digest, and a theme cannot supply overlay markup or a URL.
const MistDigest = "eed5a63647ace5310749b1ba762c80bcedd9aced311b1d01cb47e5ce66c8ef5e"

type ThemeArtwork struct {
	Path  string `json:"path"`
	Type  string `json:"type"`
	SHA   string `json:"sha256"`
	Bytes []byte `json:"bytes"`
}
type ThemePackage struct {
	ID        string          `json:"id"`
	Version   string          `json:"version"`
	Author    string          `json:"author"`
	Min       int             `json:"api_min"`
	Max       int             `json:"api_max"`
	Resources []ThemeResource `json:"resources"`
	Artwork   *ThemeArtwork   `json:"artwork,omitempty"`
}
type ThemeEnvelope struct{ Catalog, Signature, Package []byte }

var themeVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

func canonicalTheme(raw []byte, v any) bool {
	if len(raw) > ThemeLimit || strictJSON(raw, v) != nil {
		return false
	}
	b, err := json.Marshal(v)
	return err == nil && bytes.Equal(b, raw)
}
func (c *Client) ThemeCatalog(e ThemeEnvelope) (ThemeEntry, error) {
	var t ThemeEntry
	sig, err := base64.StdEncoding.DecodeString(string(e.Signature))
	if err != nil || len(e.Catalog) > 2048 || len(e.Signature) > 128 || !ed25519.Verify(c.PublicKey, e.Catalog, sig) || !canonicalTheme(e.Catalog, &t) || t.Schema != 1 || t.ID != "qingya" || !themeVersion.MatchString(t.Version) || len(t.SHA) != 64 {
		return ThemeEntry{}, errors.New("主题目录签名或格式无效")
	}
	return t, nil
}
func (c *Client) VerifyTheme(e ThemeEnvelope) (ThemePackage, error) {
	var p ThemePackage
	t, err := c.ThemeCatalog(e)
	if err != nil {
		return p, err
	}
	if len(e.Package) > ThemeLimit || fmt.Sprintf("%x", sha256.Sum256(e.Package)) != t.SHA || !canonicalTheme(e.Package, &p) || p.ID != t.ID || p.Version != t.Version || p.Author != "YZPanel" || len(p.Resources) != 1 {
		return ThemePackage{}, errors.New("主题包摘要或清单无效")
	}
	if p.Min != 1 || p.Max < 1 || p.Max > 999 {
		return ThemePackage{}, errors.New("主题接口不兼容")
	}
	r := p.Resources[0]
	data, _ := json.Marshal(r.Data)
	if r.Path != "tokens.json" || r.Type != "tokens" || r.SHA != fmt.Sprintf("%x", sha256.Sum256(data)) ||
		r.Data.Layout != "airy" || (r.Data.Accent != "jade" && r.Data.Accent != "pine") || r.Data.Icons != "outline" || (r.Data.Login != "mist" && r.Data.Login != "plain") || r.Data.Typography != "sans" {
		return ThemePackage{}, errors.New("主题资源未通过校验")
	}
	if r.Data.Login == "mist" {
		a := p.Artwork
		if a == nil || a.Path != "mist.jpg" || a.Type != "image/jpeg" || a.SHA != MistDigest || fmt.Sprintf("%x", sha256.Sum256(a.Bytes)) != MistDigest {
			return ThemePackage{}, errors.New("主题登录图片未通过校验")
		}
	} else if p.Artwork != nil {
		return ThemePackage{}, errors.New("不允许额外图片")
	}
	return p, nil
}
