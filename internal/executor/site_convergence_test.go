package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"net/http"
	"strings"
	"testing"
	"time"
)

type siteConvergenceTransport func(*http.Request) (*http.Response, error)

func (f siteConvergenceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSiteConfigurationConvergenceWaitsForExactPrimaryAndAliasAfterTwelveOldResponses(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "current.example.test", PHPVersionID: "php-8.2.33", SettingsRevision: 1, Settings: core.DefaultSiteSettings(core.SiteSettings{Domains: []string{"alias.example.test"}})}
	old := site
	old.PHPVersionID = "php-8.4.25"
	counts := map[string]int{}
	client := &http.Client{Transport: siteConvergenceTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != siteHealthPath(site) {
			t.Fatalf("unexpected health path: %s", r.URL.Path)
		}
		counts[r.Host]++
		body := siteHealthBody(site)
		if r.Host == site.Domain && counts[r.Host] <= 13 || r.Host == "alias.example.test" && counts[r.Host] <= 3 {
			body = siteHealthBody(old)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	err := awaitSiteConfigurationWithin(context.Background(), 2*time.Second, time.Millisecond, func(ctx context.Context) error {
		return verifySiteIngressMarkers(ctx, client, site, false)
	})
	if err != nil || counts[site.Domain] <= 13 || counts["alias.example.test"] <= 3 {
		t.Fatalf("accepted old site/alias or retained fixed attempt limit: %v %v", err, counts)
	}
}

func TestSiteConfigurationConvergenceNeverAcceptsPermanentHTTP200WithOldIdentity(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "current.example.test", PHPVersionID: "php-8.2.33", Settings: core.DefaultSiteSettings(core.SiteSettings{})}
	old := site
	old.PHPVersionID = "php-8.4.25"
	client := &http.Client{Transport: siteConvergenceTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(siteHealthBody(old)))}, nil
	})}
	err := awaitSiteConfigurationWithin(context.Background(), 40*time.Millisecond, time.Millisecond, func(ctx context.Context) error {
		return verifySiteIngressMarkers(ctx, client, site, false)
	})
	var evidence *siteIngressResponseError
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &evidence) || evidence.ExpectedSHA256 != core.Hash(siteHealthBody(site)) || evidence.SampleSHA256 != core.Hash(siteHealthBody(old)) {
		t.Fatalf("lost strict identity or final bounded diagnostic: %v", err)
	}
	if strings.Contains(err.Error(), siteHealthBody(old)) {
		t.Fatal("persisted raw response instead of bounded hashes")
	}
}

func TestSiteConfigurationConvergenceHonorsCanceledParentBeforeAnyProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := awaitSiteConfigurationWithin(ctx, time.Second, time.Millisecond, func(context.Context) error {
		called = true
		return nil
	})
	if !errors.Is(err, context.Canceled) || called {
		t.Fatal("canceled apply ran or committed a probe", err, called)
	}
}

func TestSiteConfigurationConvergenceRejectsSuccessReturningAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := awaitSiteConfigurationWithin(ctx, time.Second, time.Millisecond, func(context.Context) error {
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("late successful callback committed canceled apply", err)
	}
}

func TestSiteConfigurationConvergenceBoundsTheInFlightRequest(t *testing.T) {
	started := time.Now()
	err := awaitSiteConfigurationWithin(context.Background(), 30*time.Millisecond, time.Second, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
		t.Fatal("probe/polling escaped the readiness budget", err, time.Since(started))
	}
}
