package appcatalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

func TestThemeSignedTokensOnly(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	c := Client{PublicKey: pub}
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	raw := func(v any) []byte { b, _ := json.Marshal(v); return b }
	sign := func(b []byte) ThemeEnvelope {
		catalog := raw(ThemeEntry{1, "qingya", "1.0.0", digest(b)})
		return ThemeEnvelope{catalog, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, catalog))), b}
	}
	tokens := ThemeTokens{"airy", "jade", "outline", "plain", "sans"}
	manifest := func() ThemePackage {
		return ThemePackage{"qingya", "1.0.0", "YZPanel", 1, 1, []ThemeResource{{"tokens.json", "tokens", digest(raw(tokens)), tokens}}, nil}
	}
	good := sign(raw(manifest()))
	if _, e := c.VerifyTheme(good); e != nil {
		t.Fatal(e)
	}
	if _, e := c.verifyCatalogEnvelope(good.Catalog, good.Signature); e == nil {
		t.Fatal("old parser accepted separate theme catalog")
	}
	for name, mutate := range map[string]func(*ThemePackage){
		"path": func(p *ThemePackage) { p.Resources[0].Path = "../tokens.json" },
		"image": func(p *ThemePackage) {
			p.Artwork = &ThemeArtwork{Path: "mist.jpg", Type: "image/jpeg", SHA: MistDigest, Bytes: []byte("fake")}
		},
		"script":          func(p *ThemePackage) { p.Resources[0].Type = "javascript" },
		"incompatible":    func(p *ThemePackage) { p.Min = 2; p.Max = 2 },
		"id mismatch":     func(p *ThemePackage) { p.ID = "classic" },
		"resource digest": func(p *ThemePackage) { p.Resources[0].SHA = digest(nil) },
		"foreign URL": func(p *ThemePackage) {
			r := &p.Resources[0]
			r.Data.Login = "https://invalid.example"
			r.SHA = digest(raw(r.Data))
		},
		"oversized":   func(p *ThemePackage) { p.Author = string(make([]byte, ThemeLimit+1)) },
		"extra asset": func(p *ThemePackage) { p.Resources = append(p.Resources, p.Resources[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			p := manifest()
			mutate(&p)
			if _, e := c.VerifyTheme(sign(raw(p))); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, prefix := range []string{`{"html":"x",`, `{"id":"classic",`} {
		if _, err := c.VerifyTheme(sign(append([]byte(prefix), good.Package[1:]...))); err == nil {
			t.Fatal("extra JSON key accepted")
		}
	}
	bad := good
	bad.Package = []byte("{}")
	if _, e := c.VerifyTheme(bad); e == nil {
		t.Fatal("digest")
	}
	good.Signature[0] ^= 1
	if _, e := c.VerifyTheme(good); e == nil {
		t.Fatal("signature")
	}
}
