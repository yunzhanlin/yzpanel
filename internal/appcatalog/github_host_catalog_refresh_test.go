package appcatalog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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

func TestOfficialHostCatalogSwitchPreservesCandidateCacheAndLoadsStable(t *testing.T) {
	for _, tampered := range []bool{false, true} {
		name := "verified_old_channel"
		if tampered {
			name = "unknown_bad_signature"
		}
		t.Run(name, func(t *testing.T) {
			client, key := githubCatalogFixture(t)
			scope := CatalogScope{Platform: "debian-13", Architecture: "arm64"}
			cache := t.TempDir()
			legacy := filepath.Join(cache, "platforms", scope.Platform, scope.Architecture, "catalog-v1.bundle.json")
			var candidate catalogBundle
			if err := json.Unmarshal([]byte(scopedGitHubBundle(t, key, nil, "2.1.0", "2026-10-10T11:00:00Z", strings.Repeat("a", 64))), &candidate); err != nil {
				t.Fatal(err)
			}
			candidate.Catalog = strings.ReplaceAll(candidate.Catalog, DefaultBaseURL+"/dist/apps/", CandidateBaseURL+"/dist/apps/")
			if !tampered {
				candidate.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(candidate.Catalog)))
			}
			old, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if err := atomicWrite(legacy, old, 0600); err != nil {
				t.Fatal(err)
			}
			commit := strings.Repeat("b", 40)
			globalReads := 0
			client.HTTP = &http.Client{Transport: githubCatalogTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Host + r.URL.Path {
				case "api.github.com/repos/yunzhanlin/yunzhan-apps/git/ref/heads/main":
					return githubCatalogResponse(r, 200, githubCatalogReference(commit)), nil
				case "raw.githubusercontent.com/yunzhanlin/yunzhan-apps/" + commit + scope.bundlePath():
					return githubCatalogResponse(r, 404, ""), nil
				case "raw.githubusercontent.com/yunzhanlin/yunzhan-apps/" + commit + "/signatures/catalog-v1.bundle.json":
					globalReads++
					return githubCatalogResponse(r, 200, scopedGitHubBundle(t, key, nil, "1.1.0", "2026-10-10T10:00:00Z", strings.Repeat("b", 64))), nil
				}
				t.Fatalf("unexpected reference or package request %s", r.URL.Path)
				return nil, errors.New("unexpected request")
			})}
			result, info, err := client.RefreshCatalogForHost(t.Context(), cache, scope)
			if tampered {
				if !errors.Is(err, os.ErrNotExist) || globalReads != 0 {
					t.Fatal("invalid legacy cache was accepted as a verified previous channel", err, globalReads)
				}
			} else {
				if err != nil || info.Stale || info.ResolvedCommit != commit || globalReads != 1 || len(result.Apps) != 1 || result.Apps[0].Version != "1.1.0" {
					t.Fatal("stable signed refresh was blocked by previous candidate cache", result, info, err, globalReads)
				}
				active := filepath.Join(cache, "channels", "stable", "platforms", scope.Platform, scope.Architecture)
				if _, _, err = client.cachedHostCatalog(active, &scope); err != nil {
					t.Fatal("fresh stable cache was not written in its own directory", err)
				}
			}
			preserved, err := os.ReadFile(legacy)
			if err != nil || string(preserved) != string(old) {
				t.Fatal("refresh changed the former channel's original cache", err)
			}
		})
	}
}

func TestCandidateHostCatalogSwitchPreservesStableCacheAndOwnFloor(t *testing.T) {
	for _, alreadyCandidate := range []bool{false, true} {
		name := "stable_legacy"
		if alreadyCandidate {
			name = "candidate_legacy"
		}
		t.Run(name, func(t *testing.T) {
			client, key := githubCatalogFixture(t)
			client.BaseURL = CandidateBaseURL
			scope := CatalogScope{Platform: "debian-12", Architecture: "arm64"}
			cache := t.TempDir()
			legacy := filepath.Join(cache, "platforms", scope.Platform, scope.Architecture, "catalog-v1.bundle.json")
			bundle := func(version, generated, digest string, candidate bool) string {
				t.Helper()
				raw := scopedGitHubBundle(t, key, nil, version, generated, digest)
				if !candidate {
					return raw
				}
				var signed catalogBundle
				if err := json.Unmarshal([]byte(raw), &signed); err != nil {
					t.Fatal(err)
				}
				signed.Catalog = strings.ReplaceAll(signed.Catalog, DefaultBaseURL+"/dist/apps/", CandidateBaseURL+"/dist/apps/")
				signed.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(signed.Catalog)))
				result, err := json.Marshal(signed)
				if err != nil {
					t.Fatal(err)
				}
				return string(result)
			}
			old := bundle("2.1.0", "2026-10-10T11:00:00Z", strings.Repeat("a", 64), alreadyCandidate)
			if err := atomicWrite(legacy, []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
			current := bundle("1.1.0", "2026-10-10T10:00:00Z", strings.Repeat("b", 64), true)
			commit := strings.Repeat("b", 40)
			rawBase := "raw.githubusercontent.com/yunzhanlin/yunzhan-apps/" + commit + "/candidate"
			client.HTTP = &http.Client{Transport: githubCatalogTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Host + r.URL.Path {
				case "api.github.com/repos/yunzhanlin/yunzhan-apps/git/ref/heads/codex/app-candidate":
					reference := strings.Replace(githubCatalogReference(commit), "refs/heads/main", "refs/heads/codex/app-candidate", 1)
					return githubCatalogResponse(r, 200, reference), nil
				case rawBase + scope.bundlePath():
					return githubCatalogResponse(r, 404, ""), nil
				case rawBase + "/signatures/catalog-v1.bundle.json":
					return githubCatalogResponse(r, 200, current), nil
				}
				t.Fatalf("unexpected request %s", r.URL.String())
				return nil, errors.New("unexpected request")
			})}
			result, info, err := client.RefreshCatalogForHost(t.Context(), cache, scope)
			if err != nil || len(result.Apps) != 1 {
				t.Fatal("missing verified catalogue", result, info, err)
			}
			if alreadyCandidate {
				if !info.Stale || result.Apps[0].Version != "2.1.0" {
					t.Fatal("existing candidate rollback floor was lost", result, info)
				}
			} else {
				if info.Stale || result.Apps[0].Version != "1.1.0" {
					t.Fatal("stable cache blocked the candidate channel", result, info)
				}
				active := filepath.Join(cache, "channels", "candidate", "platforms", scope.Platform, scope.Architecture)
				if _, _, err := client.cachedHostCatalog(active, &scope); err != nil {
					t.Fatal("candidate cache was not written to its own directory", err)
				}
			}
			preserved, err := os.ReadFile(legacy)
			if err != nil || string(preserved) != old {
				t.Fatal("original legacy cache was modified", err)
			}
		})
	}
}
