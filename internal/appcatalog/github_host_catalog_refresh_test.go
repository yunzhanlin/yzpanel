package appcatalog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func scopedGitHubBundle(t *testing.T, key ed25519.PrivateKey, scope *CatalogScope, version, generated, digest string) string {
	t.Helper()
	var bundle catalogBundle
	if err := json.Unmarshal([]byte(githubCatalogBundle(t, key, version, generated, digest)), &bundle); err != nil {
		t.Fatal(err)
	}
	var catalog Catalog
	if err := json.Unmarshal([]byte(bundle.Catalog), &catalog); err != nil {
		t.Fatal(err)
	}
	catalog.Scope = scope
	raw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(catalogBundle{Catalog: string(raw), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestOfficialHostCatalogRefreshBindsEveryReadToOneCommitAndFailsClosed(t *testing.T) {
	c, key := githubCatalogFixture(t)
	scope := CatalogScope{Platform: "debian-13", Architecture: "arm64"}
	oldCommit, newCommit := strings.Repeat("a", 40), strings.Repeat("b", 40)
	commit, mode := oldCommit, "normal"
	calls := []string{}
	c.HTTP = &http.Client{Transport: githubCatalogTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.String())
		if r.URL.Host == "api.github.com" && r.URL.Path == "/repos/yunzhanlin/yunzhan-apps/git/ref/heads/main" {
			if mode == "offline" {
				return nil, errors.New("synthetic reference outage")
			}
			return githubCatalogResponse(r, 200, githubCatalogReference(commit)), nil
		}
		if r.URL.RawQuery != "" || r.URL.String() != githubCatalogCommitBase+commit+scope.bundlePath() {
			t.Fatalf("host read escaped resolved immutable scope: %s", r.URL)
		}
		selected := scope
		if mode == "foreign-scope" {
			selected.Architecture = "amd64"
		}
		version, at, digest := "1.1.0", "2026-10-10T10:00:00Z", strings.Repeat("1", 64)
		if commit == newCommit {
			version, at, digest = "1.2.0", "2026-10-10T11:00:00Z", strings.Repeat("2", 64)
		}
		return githubCatalogResponse(r, 200, scopedGitHubBundle(t, key, &selected, version, at, digest)), nil
	})}
	cache := t.TempDir()
	original, info, err := c.LoadCatalogForHost(t.Context(), cache, 0, scope)
	if err != nil || info.Stale || info.ResolvedCommit != oldCommit || original.Apps[0].Version != "1.1.0" || len(calls) != 2 {
		t.Fatal(original, info, err, calls)
	}
	commit = newCommit
	updated, info, err := c.RefreshCatalogForHost(t.Context(), cache, scope)
	if err != nil || info.Stale || info.ResolvedCommit != newCommit || updated.Apps[0].Version != "1.2.0" || len(calls) != 4 {
		t.Fatal(updated, info, err, calls)
	}
	before := len(calls)
	cached, info, err := c.LoadCatalogForHost(t.Context(), cache, time.Hour, scope)
	if err != nil || cached.Apps[0].Version != "1.2.0" || info.CheckedAt != "" || info.ResolvedCommit != "" || len(calls) != before {
		t.Fatal("cache invented a new reference check", cached, info, err)
	}
	mode = "foreign-scope"
	retained, info, err := c.RefreshCatalogForHost(t.Context(), cache, scope)
	if err != nil || !info.Stale || info.ResolvedCommit != "" || retained.Scope == nil || *retained.Scope != scope || retained.Apps[0].Version != "1.2.0" || len(calls) != before+2 {
		t.Fatal("foreign scope was accepted or silently fell back", retained, info, err, calls)
	}
	mode = "offline"
	before = len(calls)
	retained, info, err = c.RefreshCatalogForHost(t.Context(), cache, scope)
	if err != nil || !info.Stale || info.CheckedAt == "" || info.ResolvedCommit != "" || retained.Apps[0].Version != "1.2.0" || len(calls) != before+1 {
		t.Fatal("offline refresh adopted cached state as fresh", retained, info, err, calls)
	}
}

func TestHostCatalogQueueWaitHonorsCancellation(t *testing.T) {
	c, _ := githubCatalogFixture(t)
	c.catalogOnce.Do(func() { c.catalogGate = make(chan struct{}, 1) })
	c.catalogGate <- struct{}{}
	defer func() { <-c.catalogGate }()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := c.RefreshCatalogForHost(ctx, t.TempDir(), CatalogScope{Platform: "debian-13", Architecture: "arm64"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("host queue ignored cancellation", err)
	}
}
