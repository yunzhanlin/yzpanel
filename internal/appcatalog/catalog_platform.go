package appcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type CatalogScope struct {
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
}

func (s CatalogScope) bundlePath() string {
	return "/signatures/platforms/" + s.Platform + "/" + s.Architecture + "/catalog-v1.bundle.json"
}

var platformBundlePattern = regexp.MustCompile(`^/signatures/platforms/[a-z0-9][a-z0-9.-]{1,31}/(amd64|arm64)/catalog-v1\.bundle\.json$`)

func (c *Client) verifyCatalogForScope(raw, signature []byte, scope *CatalogScope, allowGlobal bool) (Catalog, error) {
	catalog, err := c.verifyCatalogEnvelope(raw, signature)
	if err != nil {
		return Catalog{}, err
	}
	if catalog.Scope == nil && (scope == nil || allowGlobal) || catalog.Scope != nil && scope != nil && *catalog.Scope == *scope {
		return catalog, nil
	}
	return Catalog{}, errors.New("签名应用目录与当前系统及架构不匹配")
}

func (c *Client) fetchCatalogBundle(ctx context.Context, path string, scope *CatalogScope) (Catalog, []byte, []byte, error) {
	return c.fetchCatalogBundleResolved(ctx, "", path, scope)
}
func (c *Client) fetchCatalogBundleResolved(ctx context.Context, commit, path string, scope *CatalogScope) (Catalog, []byte, []byte, error) {
	bundleRaw, err := c.getCatalogAtCommit(ctx, commit, strings.TrimPrefix(path, "/"), 3*maxCatalogBytes)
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

func (c *Client) cachedHostCatalog(cacheDir string, scope *CatalogScope) (Catalog, time.Time, error) {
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

// The former common cache location remains a rollback floor for the
// same publisher channel. A signed cache from the other channel is retained
// there, but must not prevent the new channel's ordinary unscoped fallback.
func (c *Client) cachedHostCatalogWithLegacy(active, legacy string, scope *CatalogScope, other *Client) (Catalog, time.Time, error) {
	catalog, modified, err := c.cachedHostCatalog(active, scope)
	if !errors.Is(err, os.ErrNotExist) || active == legacy {
		return catalog, modified, err
	}
	catalog, modified, err = c.cachedHostCatalog(legacy, scope)
	// A candidate client can also validate stable signatures to read prior
	// install receipts. That compatibility must not assign a stable legacy
	// catalogue to the candidate channel's rollback history.
	if other != nil && !errors.Is(err, os.ErrNotExist) && (err != nil || c.BaseURL == CandidateBaseURL) {
		if _, _, otherErr := other.cachedHostCatalog(legacy, scope); otherErr == nil {
			return Catalog{}, time.Time{}, os.ErrNotExist
		}
	}
	return catalog, modified, err
}

func (c *Client) LoadCatalogForHost(ctx context.Context, cacheDir string, maxAge time.Duration, scope CatalogScope) (Catalog, LoadInfo, error) {
	if !platformBundlePattern.MatchString(scope.bundlePath()) {
		return Catalog{}, LoadInfo{}, errors.New("应用目录系统或架构标识无效")
	}
	return c.loadHostCatalog(ctx, cacheDir, maxAge, &scope, false)
}

func (c *Client) RefreshCatalogForHost(ctx context.Context, cacheDir string, scope CatalogScope) (Catalog, LoadInfo, error) {
	if !platformBundlePattern.MatchString(scope.bundlePath()) {
		return Catalog{}, LoadInfo{}, errors.New("应用目录系统或架构标识无效")
	}
	return c.loadHostCatalog(ctx, cacheDir, 0, &scope, true)
}
func (c *Client) loadHostCatalog(ctx context.Context, cacheDir string, maxAge time.Duration, scope *CatalogScope, refreshReference bool) (Catalog, LoadInfo, error) {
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
	legacyGlobal := cacheDir
	var other *Client
	switch c.BaseURL {
	case DefaultBaseURL:
		cacheDir = filepath.Join(cacheDir, "channels", "stable")
		other = &Client{BaseURL: CandidateBaseURL, PublicKey: c.PublicKey}
	case CandidateBaseURL:
		cacheDir = filepath.Join(cacheDir, "channels", "candidate")
		other = &Client{BaseURL: DefaultBaseURL, PublicKey: c.PublicKey}
	}
	globalCacheDir, legacyCacheDir := cacheDir, legacyGlobal
	if scope != nil {
		cacheDir = filepath.Join(cacheDir, "platforms", scope.Platform, scope.Architecture)
		legacyCacheDir = filepath.Join(legacyCacheDir, "platforms", scope.Platform, scope.Architecture)
	}
	cached, modified, cacheErr := c.cachedHostCatalogWithLegacy(cacheDir, legacyCacheDir, scope, other)
	if cacheErr == nil && maxAge > 0 && time.Since(modified) <= maxAge {
		if retry := c.githubBackoff(); retry != nil {
			return cached, catalogFailureInfo(modified, retry), nil
		}
		return cached, LoadInfo{Source: "verified-cache", FetchedAt: modified.UTC().Format(time.RFC3339)}, nil
	}
	var catalog Catalog
	var raw, signature []byte
	commit, fetchErr := c.resolveCatalogCommit(ctx, refreshReference)
	if fetchErr == nil {
		if scope != nil {
			catalog, raw, signature, fetchErr = c.fetchCatalogBundleResolved(ctx, commit, scope.bundlePath(), scope)
		}
		if scope == nil || errors.Is(fetchErr, os.ErrNotExist) && (errors.Is(cacheErr, os.ErrNotExist) || cacheErr == nil && cached.Scope == nil) {
			catalog, raw, signature, _, fetchErr = c.fetchCatalogResolved(ctx, commit)
		}
	}
	// Use the previous unscoped cache as the rollback floor on the first
	// refresh after an upgrade. It never grants access to a different scope.
	if scope != nil && errors.Is(cacheErr, os.ErrNotExist) {
		cached, modified, cacheErr = c.cachedHostCatalogWithLegacy(globalCacheDir, legacyGlobal, nil, other)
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
		return catalog, LoadInfo{Source: "github", FetchedAt: now, CheckedAt: now, ResolvedCommit: commit, ReferenceTransport: c.catalogReferenceTransport(commit)}, nil
	}
	if cacheErr == nil {
		return cached, catalogFailureInfo(modified, fetchErr), nil
	}
	return Catalog{}, LoadInfo{}, fetchErr
}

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
	return c.verifyManifestDataWithAvailability(item, raw, func(string) bool { return true })
}

func CheckPanelRequirements(m Manifest) error {
	return validatePanelRequirements(m, panelFeaturesForApplication(m.ID))
}
