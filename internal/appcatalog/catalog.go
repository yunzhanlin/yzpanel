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

type Catalog struct {
	Scope         *CatalogScope `json:"scope,omitempty"`
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Repository    string        `json:"repository"`
	Apps          []CatalogItem `json:"apps"`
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
	SchemaVersion         int              `json:"schema_version"`
	ID                    string           `json:"id"`
	Name                  string           `json:"name"`
	Category              string           `json:"category"`
	Version               string           `json:"version"`
	Summary               string           `json:"summary"`
	Stage                 string           `json:"stage"`
	Risk                  string           `json:"risk"`
	Delivery              Delivery         `json:"delivery"`
	Compatibility         Compatibility    `json:"compatibility"`
	Capabilities          []string         `json:"capabilities"`
	Health                Health           `json:"health"`
	Uninstall             Uninstall        `json:"uninstall"`
	RuleFeeds             []RuleFeed       `json:"rule_feeds,omitempty"`
	RuleDataChannel       *RuleDataChannel `json:"rule_data_channel,omitempty"`
	GeoDataChannel        *GeoDataChannel  `json:"geo_data_channel,omitempty"`
	CountryDataChannel    *GeoDataChannel  `json:"country_data_channel,omitempty"`
	RequiredPanelFeatures []string         `json:"required_panel_features,omitempty"`
}

type LoadInfo struct {
	Source             string `json:"source"`
	Stale              bool   `json:"stale"`
	FetchedAt          string `json:"fetched_at,omitempty"`
	CheckedAt          string `json:"checked_at,omitempty"`
	Error              string `json:"error,omitempty"`
	ResolvedCommit     string `json:"resolved_commit,omitempty"`
	RetryAt            string `json:"retry_at,omitempty"`
	ReferenceTransport string `json:"reference_transport,omitempty"`
}

// Both signature and payload travel and are cached as one atomic unit. The
// signed bytes remain identical to the backwards-compatible v1 catalog.
type catalogBundle struct {
	Catalog   string `json:"catalog"`
	Signature string `json:"signature"`
}

type Client struct {
	cacheMu                 sync.Mutex
	BaseURL                 string
	PublicKey               ed25519.PublicKey
	HTTP                    *http.Client
	catalogOnce             sync.Once
	catalogGate             chan struct{}
	manifestOnce            sync.Once
	manifestGate            chan struct{}
	githubRefMu             sync.Mutex
	githubRetry             *githubCatalogRetryError
	githubFailures          uint
	githubGitRetry          *githubCatalogRetryError
	githubGitFailures       uint
	githubResolvedCommit    string
	githubResolvedTransport string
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
	base, err := officialCatalogBaseURL(officialCatalogChannel)
	if err != nil {
		panic(err)
	}
	client, err := New(base, []byte(defaultPublicKey), nil)
	if err != nil {
		panic(err)
	}
	return client
}

// NewRegistryClient gives the application store two sequential HTTPS reads
// within a bounded request, including on slow official connections.
func NewRegistryClient() *Client {
	client := Default()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSHandshakeTimeout = 24 * time.Second
	client.HTTP.Transport = transport
	client.HTTP.Timeout = 28 * time.Second
	return client
}

func (c *Client) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	if !(strings.HasPrefix(rawURL, c.BaseURL+"/") && platformBundlePattern.MatchString(strings.TrimPrefix(rawURL, c.BaseURL))) && rawURL != c.BaseURL+"/dist/catalog-v1.json" && rawURL != c.BaseURL+"/signatures/catalog-v1.sig" && rawURL != c.BaseURL+"/signatures/catalog-v1.bundle.json" && rawURL != c.BaseURL+"/data/geodata/dbip-city-lite-v1/catalog.signed.json" && !strings.HasPrefix(rawURL, c.BaseURL+"/dist/apps/") {
		return nil, errors.New("拒绝访问未授权的应用仓库地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")
	// Legacy/custom mutable catalogs request cache revalidation. The official
	// catalog separately resolves an immutable commit, rather than relying on
	// this timestamp as proof that a branch response is current.
	if !strings.Contains(rawURL, "/dist/apps/") || rawURL == c.BaseURL+"/dist/apps/network-threat-detection/rule-data/"+ruleDataChannelID+"/catalog-v1.bundle.json" {
		q := req.URL.Query()
		q.Set("check", fmt.Sprint(time.Now().UnixNano()))
		req.URL.RawQuery = q.Encode()
	}
	return c.readResponse(req, limit)
}

// A supplied client may allow redirects. Closed repository reads never follow
// them, so neither a branch lookup nor a signed package can widen its origin.
func (c *Client) readResponse(req *http.Request, limit int64) ([]byte, error) {
	if c == nil || c.HTTP == nil || req == nil || limit < 1 {
		return nil, errors.New("应用仓库读取环境或容量无效")
	}
	// One response budget, not one new budget per attempt. All caller deadlines
	// remain parents. A supplied zero-timeout client still gets a finite budget.
	budget := c.HTTP.Timeout
	if budget <= 0 {
		budget = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(req.Context(), budget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	original := req.Clone(ctx)
	raw, err := c.readResponseOnce(original, limit)
	// Only an interrupted, idempotent, body-less GET can be read again. No
	// status, quota, redirect, capacity, JSON or signature failure is retried.
	if err == nil || original.Method != http.MethodGet || original.Body != nil && original.Body != http.NoBody || !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return raw, err
	}
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The retry delay and deadline can expire while the scheduler is busy.
	// Check the absolute deadline even if its cancellation callback has not run.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return nil, context.DeadlineExceeded
	}
	// Preserve the exact resolved commit, URL/query, headers and origin. Do not
	// re-resolve a branch, switch transports or fall back to mutable main.
	return c.readResponseOnce(original.Clone(ctx), limit)
}

func (c *Client) readResponseOnce(req *http.Request, limit int64) ([]byte, error) {
	transport := *c.HTTP
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if officialCatalogReferenceURL(req.URL.String()) || req.URL.String() == githubCatalogGitRefURL {
		transport.Jar = nil
	}
	resp, err := transport.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if (officialCatalogReferenceURL(req.URL.String()) || req.URL.String() == githubCatalogGitRefURL) && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) {
		retry := githubCatalogRetry(resp, time.Now())
		if req.URL.String() == githubCatalogGitRefURL {
			retry.primaryQuota = false
			retry.transport = "git-smart-http"
		}
		return nil, retry
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("应用仓库 HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, errors.New("应用仓库响应超过上限")
	}
	if req.URL.String() == githubCatalogGitRefURL {
		values := resp.Header.Values("Content-Type")
		if len(values) != 1 || values[0] != "application/x-git-upload-pack-advertisement" {
			return nil, errors.New("官方 Git 引用响应类型无效")
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("应用仓库响应超过上限")
	}
	if resp.ContentLength > 0 && int64(len(body)) < resp.ContentLength {
		return nil, io.ErrUnexpectedEOF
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
	verifiedPackageBase := ""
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
		packageBase := c.BaseURL
		// Candidate programmes must still verify previously installed stable
		// signed records after a programme upgrade. This is one-way OFFLINE
		// compatibility, not a network fallback, mixed catalogue or new key.
		if c.BaseURL == CandidateBaseURL && app.PackageURL == fmt.Sprintf("%s/dist/apps/%s/%s/manifest.json", DefaultBaseURL, app.ID, app.Version) {
			packageBase = DefaultBaseURL
		}
		if verifiedPackageBase != "" && verifiedPackageBase != packageBase {
			return errors.New("应用目录不能混用正式与候选包命名空间")
		}
		verifiedPackageBase = packageBase
		expected := fmt.Sprintf("%s/dist/apps/%s/%s/manifest.json", packageBase, app.ID, app.Version)
		if app.PackageURL != expected {
			return errors.New("应用包地址不在受信仓库路径中")
		}
		if digest, err := hex.DecodeString(app.SHA256); err != nil || len(digest) != sha256.Size {
			return errors.New("应用包 SHA-256 无效")
		}
	}
	return nil
}

func (c *Client) verifyCatalogEnvelope(raw, signature []byte) (Catalog, error) {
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
	catalog, raw, signature, _, err := c.fetchCatalog(ctx, false)
	return catalog, raw, signature, err
}

func (c *Client) fetchCatalog(ctx context.Context, refreshReference bool) (Catalog, []byte, []byte, string, error) {
	var empty Catalog
	commit, err := c.resolveCatalogCommit(ctx, refreshReference)
	if err != nil {
		return empty, nil, nil, "", err
	}
	return c.fetchCatalogResolved(ctx, commit)
}

// All files for one read come from the same immutable reference resolution.
func (c *Client) fetchCatalogResolved(ctx context.Context, commit string) (Catalog, []byte, []byte, string, error) {
	var empty Catalog
	bundleRaw, bundleErr := c.getCatalogAtCommit(ctx, commit, "signatures/catalog-v1.bundle.json", 3*maxCatalogBytes)
	if bundleErr == nil {
		var bundle catalogBundle
		if err := strictJSON(bundleRaw, &bundle); err != nil {
			return empty, nil, nil, "", err
		}
		if len(bundle.Catalog) > maxCatalogBytes || len(bundle.Signature) > 4096 {
			return empty, nil, nil, "", errors.New("应用目录超过上限")
		}
		raw, signature := []byte(bundle.Catalog), []byte(bundle.Signature)
		catalog, err := c.verifyCatalog(raw, signature)
		return catalog, raw, signature, commit, err
	}
	// Only a missing bundle permits the legacy two-file protocol. An invalid
	// bundle or a network failure must not silently downgrade verification.
	if !errors.Is(bundleErr, os.ErrNotExist) {
		return empty, nil, nil, "", bundleErr
	}
	raw, err := c.getCatalogAtCommit(ctx, commit, "dist/catalog-v1.json", maxCatalogBytes)
	if err != nil {
		return empty, nil, nil, "", err
	}
	signature, err := c.getCatalogAtCommit(ctx, commit, "signatures/catalog-v1.sig", 4096)
	if err != nil {
		return empty, nil, nil, "", err
	}
	catalog, err := c.verifyCatalog(raw, signature)
	return catalog, raw, signature, commit, err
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

func (c *Client) cachedCatalog(cacheDir string, scopes ...*CatalogScope) (Catalog, time.Time, error) {
	if len(scopes) > 1 {
		return Catalog{}, time.Time{}, errors.New("应用目录读取范围无效")
	}
	if len(scopes) == 1 {
		return c.cachedHostCatalog(cacheDir, scopes[0])
	}
	var empty Catalog
	bundlePath := filepath.Join(cacheDir, "catalog-v1.bundle.json")
	if raw, err := boundedRead(bundlePath, 3*maxCatalogBytes); err == nil {
		var bundle catalogBundle
		if err = strictJSON(raw, &bundle); err != nil {
			return empty, time.Time{}, err
		}
		catalog, err := c.verifyCatalog([]byte(bundle.Catalog), []byte(bundle.Signature))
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
	catalog, err := c.verifyCatalog(raw, signature)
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
	return c.loadCatalog(ctx, cacheDir, maxAge, false)
}

// RefreshCatalog requests a fresh official branch lookup and verifies the
// resulting catalog with the same signature and rollback checks as LoadCatalog.
func (c *Client) RefreshCatalog(ctx context.Context, cacheDir string) (Catalog, LoadInfo, error) {
	return c.loadCatalog(ctx, cacheDir, 0, true)
}

func (c *Client) loadCatalog(ctx context.Context, cacheDir string, maxAge time.Duration, refreshReference bool) (Catalog, LoadInfo, error) {
	c.catalogOnce.Do(func() { c.catalogGate = make(chan struct{}, 1) })
	select {
	case c.catalogGate <- struct{}{}:
		defer func() { <-c.catalogGate }()
	case <-ctx.Done():
		return Catalog{}, LoadInfo{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Catalog{}, LoadInfo{}, err
	}
	if cached, modified, err := c.cachedCatalog(cacheDir); err == nil && maxAge > 0 && time.Since(modified) <= maxAge {
		if retry := c.githubBackoff(); retry != nil {
			return cached, catalogFailureInfo(modified, retry), nil
		}
		return cached, LoadInfo{Source: "verified-cache", FetchedAt: modified.UTC().Format(time.RFC3339)}, nil
	}
	catalog, raw, signature, commit, fetchErr := c.fetchCatalog(ctx, refreshReference)
	if fetchErr == nil {
		if previous, _, err := c.cachedCatalog(cacheDir); err == nil {
			fetchErr = catalogProgress(previous, catalog)
		}
	}
	if fetchErr == nil {
		bundle, _ := json.Marshal(catalogBundle{Catalog: string(raw), Signature: string(signature)})
		if err := atomicWrite(filepath.Join(cacheDir, "catalog-v1.bundle.json"), bundle, 0600); err != nil {
			return Catalog{}, LoadInfo{}, err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		return catalog, LoadInfo{Source: "github", FetchedAt: now, CheckedAt: now, ResolvedCommit: commit, ReferenceTransport: c.catalogReferenceTransport(commit)}, nil
	}
	if cached, modified, err := c.cachedCatalog(cacheDir); err == nil {
		return cached, catalogFailureInfo(modified, fetchErr), nil
	}
	return Catalog{}, LoadInfo{}, fetchErr
}

func (c *Client) FetchManifest(ctx context.Context, item CatalogItem, cacheDir string) (Manifest, error) {
	var manifest Manifest
	if err := c.validateCatalog(Catalog{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Apps: []CatalogItem{item}}); err != nil {
		return manifest, err
	}
	// A cache never authorizes a package by itself. Recheck its complete bytes
	// against the caller's already verified current catalog item on every read.
	// Serialize pulls in this client with a cancellable gate, not an unbounded
	// mutex wait. A second attempt can use the immutable verified package offline.
	c.manifestOnce.Do(func() { c.manifestGate = make(chan struct{}, 1) })
	select {
	case c.manifestGate <- struct{}{}:
		defer func() { <-c.manifestGate }()
	case <-ctx.Done():
		return manifest, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return manifest, err
	}
	cache, err := openManifestCache(cacheDir, item)
	if err != nil {
		return manifest, err
	}
	defer cache.Close()
	if raw, err := cache.Read(); err == nil {
		if err := ctx.Err(); err != nil {
			return manifest, err
		}
		return c.verifyManifestData(item, raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return manifest, err
	}
	raw, err := c.get(ctx, item.PackageURL, maxManifestBytes)
	if err != nil {
		return manifest, err
	}
	manifest, err = c.verifyManifestData(item, raw)
	if err != nil {
		return Manifest{}, err
	}
	if err = ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if err = cache.Publish(raw); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// The network pull and root-side offline authority verification share the
// exact same manifest binding and capability validation contract.
func (c *Client) verifyManifestData(item CatalogItem, raw []byte) (Manifest, error) {
	return c.verifyManifestDataWithAvailability(item, raw, panelFeaturesForApplication(item.ID))
}

// The availability seam is private and used ONLY by ABI/crypto fixtures.
// Production always supplies the actual compiled feature set above.
func (c *Client) verifyManifestDataWithAvailability(item CatalogItem, raw []byte, available func(string) bool) (Manifest, error) {
	var manifest Manifest
	if len(raw) == 0 || len(raw) > maxManifestBytes {
		return manifest, errors.New("应用包超过容量或为空")
	}
	if err := c.validateCatalog(Catalog{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Apps: []CatalogItem{item}}); err != nil {
		return manifest, err
	}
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
	if err := validatePanelRequirements(manifest, available); err != nil {
		return Manifest{}, err
	}
	if err := validateRuleFeeds(manifest); err != nil {
		return Manifest{}, err
	}
	if err := validateGeoDataChannel(manifest); err != nil {
		return Manifest{}, err
	}
	if err := validateCountryDataChannel(manifest); err != nil {
		return Manifest{}, err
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

// A host-specific signed catalog cannot replace the global cache namespace.
func (c *Client) verifyCatalog(raw, signature []byte) (Catalog, error) {
	catalog, err := c.verifyCatalogEnvelope(raw, signature)
	if err != nil {
		return Catalog{}, err
	}
	if catalog.Scope != nil {
		return Catalog{}, errors.New("指定系统目录不能作为全局应用目录")
	}
	return catalog, nil
}
