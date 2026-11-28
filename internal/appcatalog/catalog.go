package appcatalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const DefaultBaseURL = "https://raw.githubusercontent.com/yunzhanlin/yunzhan-apps/main"

const defaultPublicKey = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAq/Lp03Rt0HZlhJF6fac3sFsb2Tq2Q75cFL+tpRNWNvc=
-----END PUBLIC KEY-----
`

const maxCatalogBytes = 2 << 20
const maxManifestBytes = 128 << 10

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
var targetPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,127}$`)
var versionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,3}(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?$`)
var platformBundlePattern = regexp.MustCompile(`^/signatures/platforms/[a-z0-9][a-z0-9.-]{1,31}/(amd64|arm64)/catalog-v1\.bundle\.json$`)

type Catalog struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Repository    string        `json:"repository"`
	Scope         *CatalogScope `json:"scope,omitempty"`
	Apps          []CatalogItem `json:"apps"`
}

type CatalogScope struct {
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
}

func (s CatalogScope) bundlePath() string {
	return "/signatures/platforms/" + s.Platform + "/" + s.Architecture + "/catalog-v1.bundle.json"
}

type CatalogItem struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Version      string   `json:"version"`
	Summary      string   `json:"summary"`
	Stage        string   `json:"stage"`
	Risk         string   `json:"risk"`
	Provider     string   `json:"provider"`
	Target       string   `json:"target"`
	ManageRoute  string   `json:"manage_route"`
	Capabilities []string `json:"capabilities"`
	PackageURL   string   `json:"package_url"`
	SHA256       string   `json:"sha256"`
}

type Delivery struct {
	Provider    string `json:"provider"`
	Target      string `json:"target"`
	Image       string `json:"image,omitempty"`
	ManageRoute string `json:"manage_route,omitempty"`
	Isolation   string `json:"isolation,omitempty"`
}

type Compatibility struct {
	OS            []string `json:"os"`
	Architectures []string `json:"architectures"`
}

type Health struct {
	Probe  string `json:"probe"`
	Target string `json:"target,omitempty"`
}

type Uninstall struct {
	PreserveData   bool `json:"preserve_data"`
	ReferenceCheck bool `json:"reference_check"`
}

type Manifest struct {
	SchemaVersion         int           `json:"schema_version"`
	ID                    string        `json:"id"`
	Name                  string        `json:"name"`
	Category              string        `json:"category"`
	Version               string        `json:"version"`
	Summary               string        `json:"summary"`
	Stage                 string        `json:"stage"`
	Risk                  string        `json:"risk"`
	Delivery              Delivery      `json:"delivery"`
	Compatibility         Compatibility `json:"compatibility"`
	Capabilities          []string      `json:"capabilities"`
	RequiredPanelFeatures []string      `json:"required_panel_features,omitempty"`
	Health                Health        `json:"health"`
	Uninstall             Uninstall     `json:"uninstall"`
}

type LoadInfo struct {
	Source    string `json:"source"`
	Stale     bool   `json:"stale"`
	FetchedAt string `json:"fetched_at,omitempty"`
	CheckedAt string `json:"checked_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Both signature and payload travel and are cached as one atomic unit. The
// signed bytes remain identical to the backwards-compatible v1 catalog.
type catalogBundle struct {
	Catalog   string `json:"catalog"`
	Signature string `json:"signature"`
}

type Client struct {
	BaseURL   string
	PublicKey ed25519.PublicKey
	HTTP      *http.Client
	cacheMu   sync.Mutex
}

func parsePublicKey(contents []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("应用仓库公钥格式无效")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("应用仓库公钥不是 Ed25519")
	}
	return key, nil
}

func New(baseURL string, publicKeyPEM []byte, client *http.Client) (*Client, error) {
	baseURL = strings.TrimSuffix(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("应用仓库基础地址无效")
	}
	key, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{
			Timeout: 12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{BaseURL: baseURL, PublicKey: key, HTTP: client}, nil
}

func Default() *Client {
	client, err := New(DefaultBaseURL, []byte(defaultPublicKey), nil)
	if err != nil {
		panic(err)
	}
	return client
}

func (c *Client) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	path, matchesBase := strings.CutPrefix(rawURL, c.BaseURL)
	if !matchesBase || path != "/dist/catalog-v1.json" && path != "/signatures/catalog-v1.sig" && path != "/signatures/catalog-v1.bundle.json" && !platformBundlePattern.MatchString(path) && !strings.HasPrefix(path, "/dist/apps/") {
		return nil, errors.New("拒绝访问未授权的应用仓库地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")
	// GitHub raw is CDN-backed. A manual check must not reuse its old response.
	if !strings.HasPrefix(path, "/dist/apps/") {
		q := req.URL.Query()
		q.Set("check", fmt.Sprint(time.Now().UnixNano()))
		req.URL.RawQuery = q.Encode()
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("应用仓库 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("应用仓库响应超过上限")
	}
	return body, nil
}

func strictJSON(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("JSON 包含多余内容")
	}
	return nil
}

func (c *Client) validateCatalog(catalog Catalog) error {
	if catalog.SchemaVersion != 1 || len(catalog.Apps) == 0 || len(catalog.Apps) > 512 {
		return errors.New("应用目录版本或数量无效")
	}
	if _, err := time.Parse(time.RFC3339, catalog.GeneratedAt); err != nil {
		return errors.New("应用目录时间无效")
	}
	seen := map[string]bool{}
	for _, app := range catalog.Apps {
		if seen[app.ID] || !idPattern.MatchString(app.ID) || app.Name == "" || !ValidVersion(app.Version) || len(app.Summary) < 8 {
			return errors.New("应用目录包含重复或无效项")
		}
		seen[app.ID] = true
		if app.Category != "deployment" && app.Category != "professional" {
			return errors.New("应用分类无效")
		}
		if app.Stage != "ready" && app.Stage != "integration" && app.Stage != "design" {
			return errors.New("应用阶段无效")
		}
		if app.Provider != "runtime" && app.Provider != "compose" && app.Provider != "panel-module" {
			return errors.New("应用处理器无效")
		}
		if !targetPattern.MatchString(app.Target) || len(app.Capabilities) == 0 || len(app.Capabilities) > 12 {
			return errors.New("应用目录处理目标或功能无效")
		}
		expected := fmt.Sprintf("%s/dist/apps/%s/%s/manifest.json", c.BaseURL, app.ID, app.Version)
		if app.PackageURL != expected {
			return errors.New("应用包地址不在受信仓库路径中")
		}
		if digest, err := hex.DecodeString(app.SHA256); err != nil || len(digest) != sha256.Size {
			return errors.New("应用包 SHA-256 无效")
		}
	}
	return nil
}

func (c *Client) verifyCatalog(raw, signature []byte) (Catalog, error) {
	var catalog Catalog
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil || len(decoded) != ed25519.SignatureSize || !ed25519.Verify(c.PublicKey, raw, decoded) {
		return catalog, errors.New("应用目录 Ed25519 签名无效")
	}
	if err = strictJSON(raw, &catalog); err != nil {
		return catalog, fmt.Errorf("应用目录 JSON 无效: %w", err)
	}
	if err = c.validateCatalog(catalog); err != nil {
		return catalog, err
	}
	return catalog, nil
}

func (c *Client) FetchCatalog(ctx context.Context) (Catalog, []byte, []byte, error) {
	catalog, raw, signature, err := c.fetchCatalogBundle(ctx, "/signatures/catalog-v1.bundle.json", nil)
	// Only a missing bundle permits the legacy two-file protocol. An invalid
	// bundle or a network failure must not silently downgrade verification.
	if !errors.Is(err, os.ErrNotExist) {
		return catalog, raw, signature, err
	}
	raw, err = c.get(ctx, c.BaseURL+"/dist/catalog-v1.json", maxCatalogBytes)
	if err != nil {
		return Catalog{}, nil, nil, err
	}
	signature, err = c.get(ctx, c.BaseURL+"/signatures/catalog-v1.sig", 4096)
	if err != nil {
		return Catalog{}, nil, nil, err
	}
	catalog, err = c.verifyCatalogForScope(raw, signature, nil, false)
	return catalog, raw, signature, err
}

func (c *Client) verifyCatalogForScope(raw, signature []byte, scope *CatalogScope, allowGlobal bool) (Catalog, error) {
	catalog, err := c.verifyCatalog(raw, signature)
	if err != nil {
		return Catalog{}, err
	}
	if catalog.Scope == nil && (scope == nil || allowGlobal) || catalog.Scope != nil && scope != nil && *catalog.Scope == *scope {
		return catalog, nil
	}
	return Catalog{}, errors.New("签名应用目录与当前系统及架构不匹配")
}

func (c *Client) fetchCatalogBundle(ctx context.Context, path string, scope *CatalogScope) (Catalog, []byte, []byte, error) {
	bundleRaw, err := c.get(ctx, c.BaseURL+path, 3*maxCatalogBytes)
	if err != nil {
		return Catalog{}, nil, nil, err
	}
	var bundle catalogBundle
	if err = strictJSON(bundleRaw, &bundle); err != nil {
		return Catalog{}, nil, nil, err
	}
	if len(bundle.Catalog) > maxCatalogBytes || len(bundle.Signature) > 4096 {
		return Catalog{}, nil, nil, errors.New("应用目录超过上限")
	}
	raw, signature := []byte(bundle.Catalog), []byte(bundle.Signature)
	catalog, err := c.verifyCatalogForScope(raw, signature, scope, false)
	return catalog, raw, signature, err
}

func atomicWrite(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".catalog-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err = tmp.Chmod(mode); err == nil {
		_, err = tmp.Write(body)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	return err
}

func (c *Client) cachedCatalog(cacheDir string, scope *CatalogScope) (Catalog, time.Time, error) {
	var empty Catalog
	bundlePath := filepath.Join(cacheDir, "catalog-v1.bundle.json")
	if raw, err := boundedRead(bundlePath, 3*maxCatalogBytes); err == nil {
		var bundle catalogBundle
		if err = strictJSON(raw, &bundle); err != nil {
			return empty, time.Time{}, err
		}
		catalog, err := c.verifyCatalogForScope([]byte(bundle.Catalog), []byte(bundle.Signature), scope, true)
		if err != nil {
			return empty, time.Time{}, err
		}
		info, err := os.Stat(bundlePath)
		if err != nil {
			return empty, time.Time{}, err
		}
		return catalog, info.ModTime(), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, time.Time{}, err
	}
	rawPath := filepath.Join(cacheDir, "catalog-v1.json")
	sigPath := filepath.Join(cacheDir, "catalog-v1.sig")
	raw, err := boundedRead(rawPath, maxCatalogBytes)
	if err != nil {
		return empty, time.Time{}, err
	}
	signature, err := boundedRead(sigPath, 4096)
	if err != nil {
		return empty, time.Time{}, err
	}
	catalog, err := c.verifyCatalogForScope(raw, signature, nil, false)
	if err != nil {
		return empty, time.Time{}, err
	}
	info, err := os.Stat(rawPath)
	if err != nil {
		return empty, time.Time{}, err
	}
	return catalog, info.ModTime(), nil
}

func (c *Client) LoadCatalog(ctx context.Context, cacheDir string, maxAge time.Duration) (Catalog, LoadInfo, error) {
	return c.loadCatalog(ctx, cacheDir, maxAge, nil)
}

// LoadCatalogForHost uses an exact signed platform and architecture when the
// repository publishes a host catalog. A host that has read one keeps its
// own verified cache if that endpoint later disappears.
func (c *Client) LoadCatalogForHost(ctx context.Context, cacheDir string, maxAge time.Duration, scope CatalogScope) (Catalog, LoadInfo, error) {
	if !platformBundlePattern.MatchString(scope.bundlePath()) {
		return Catalog{}, LoadInfo{}, errors.New("应用目录系统或架构标识无效")
	}
	return c.loadCatalog(ctx, cacheDir, maxAge, &scope)
}

func (c *Client) loadCatalog(ctx context.Context, cacheDir string, maxAge time.Duration, scope *CatalogScope) (Catalog, LoadInfo, error) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	globalCacheDir := cacheDir
	if scope != nil {
		cacheDir = filepath.Join(cacheDir, "platforms", scope.Platform, scope.Architecture)
	}
	cached, modified, cacheErr := c.cachedCatalog(cacheDir, scope)
	if cacheErr == nil && maxAge > 0 && time.Since(modified) <= maxAge {
		return cached, LoadInfo{Source: "verified-cache", FetchedAt: modified.UTC().Format(time.RFC3339)}, nil
	}
	var catalog Catalog
	var raw, signature []byte
	var fetchErr error
	if scope != nil {
		catalog, raw, signature, fetchErr = c.fetchCatalogBundle(ctx, scope.bundlePath(), scope)
	}
	if scope == nil || errors.Is(fetchErr, os.ErrNotExist) && (errors.Is(cacheErr, os.ErrNotExist) || cacheErr == nil && cached.Scope == nil) {
		catalog, raw, signature, fetchErr = c.FetchCatalog(ctx)
	}
	// Use the previous unscoped cache as the rollback floor on the first
	// refresh after an upgrade. It never grants access to a different scope.
	if scope != nil && errors.Is(cacheErr, os.ErrNotExist) {
		cached, modified, cacheErr = c.cachedCatalog(globalCacheDir, nil)
	}
	if fetchErr == nil && cacheErr == nil {
		fetchErr = catalogProgress(cached, catalog)
	}
	if fetchErr == nil {
		bundle, _ := json.Marshal(catalogBundle{Catalog: string(raw), Signature: string(signature)})
		if err := atomicWrite(filepath.Join(cacheDir, "catalog-v1.bundle.json"), bundle, 0600); err != nil {
			return Catalog{}, LoadInfo{}, err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		return catalog, LoadInfo{Source: "github", FetchedAt: now, CheckedAt: now}, nil
	}
	if cacheErr == nil {
		return cached, LoadInfo{Source: "verified-cache", Stale: true, FetchedAt: modified.UTC().Format(time.RFC3339), CheckedAt: time.Now().UTC().Format(time.RFC3339), Error: "仓库检查失败: " + fetchErr.Error()}, nil
	}
	return Catalog{}, LoadInfo{}, fetchErr
}

func (c *Client) FetchManifest(ctx context.Context, item CatalogItem, cacheDir string) (Manifest, error) {
	manifest, raw, err := c.fetchManifest(ctx, item)
	if err != nil {
		return Manifest{}, err
	}
	if err = CheckPanelRequirements(manifest); err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(cacheDir, manifest.ID, manifest.Version, "manifest.json")
	if err = atomicWrite(path, raw, 0600); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// InspectManifest reads immutable package metadata for the store's availability
// display. Its separate cache never grants installation authority. Every cache
// read is verified against the current signed catalog item; actions still fetch
// and validate the package again through FetchManifest.
func (c *Client) InspectManifest(ctx context.Context, item CatalogItem, cacheDir string) (Manifest, error) {
	if err := c.validateManifestItem(item); err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(cacheDir, item.ID, item.Version, item.SHA256+".json")
	if raw, err := boundedRead(path, maxManifestBytes); err == nil {
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) == item.SHA256 {
			// Unknown future fields remain unsupported, but immutable signed
			// metadata need not be downloaded on every inventory refresh.
			return c.verifyManifest(item, raw)
		}
	}
	manifest, raw, err := c.fetchManifest(ctx, item)
	if raw != nil {
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) == item.SHA256 {
			if cacheErr := atomicWrite(path, raw, 0600); cacheErr != nil {
				return Manifest{}, cacheErr
			}
		}
	}
	return manifest, err
}

func (c *Client) validateManifestItem(item CatalogItem) error {
	return c.validateCatalog(Catalog{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Apps: []CatalogItem{item}})
}

func (c *Client) fetchManifest(ctx context.Context, item CatalogItem) (Manifest, []byte, error) {
	if err := c.validateManifestItem(item); err != nil {
		return Manifest{}, nil, err
	}
	raw, err := c.get(ctx, item.PackageURL, maxManifestBytes)
	if err != nil {
		return Manifest{}, nil, err
	}
	manifest, err := c.verifyManifest(item, raw)
	return manifest, raw, err
}

func (c *Client) verifyManifest(item CatalogItem, raw []byte) (Manifest, error) {
	var manifest Manifest
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != item.SHA256 {
		return manifest, errors.New("应用包 SHA-256 与已签名目录不一致")
	}
	if err := strictJSON(raw, &manifest); err != nil {
		return manifest, err
	}
	if manifest.SchemaVersion != 1 || manifest.ID != item.ID || manifest.Name != item.Name || manifest.Version != item.Version || manifest.Category != item.Category || manifest.Stage != item.Stage || manifest.Risk != item.Risk {
		return Manifest{}, errors.New("应用包身份与目录不一致")
	}
	if manifest.Delivery.Provider != item.Provider || manifest.Delivery.Target != item.Target || manifest.Delivery.ManageRoute != item.ManageRoute || !targetPattern.MatchString(manifest.Delivery.Target) || len(manifest.Capabilities) == 0 || len(manifest.Capabilities) > 12 {
		return Manifest{}, errors.New("应用包处理器或功能声明无效")
	}
	if manifest.Stage != "ready" {
		return Manifest{}, errors.New("该应用尚未通过安装验收")
	}
	return manifest, nil
}

func Find(catalog Catalog, id string) (CatalogItem, bool) {
	for _, app := range catalog.Apps {
		if app.ID == id {
			return app, true
		}
	}
	return CatalogItem{}, false
}
