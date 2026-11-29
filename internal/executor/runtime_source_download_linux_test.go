//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/runtimecatalog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuntimeSourceDownloadOfficialArchiveBudget(t *testing.T) {
	r, ok := runtimecatalog.Find(runtimecatalog.ApacheCurrentID)
	if !ok {
		t.Fatal("catalogue absent")
	}
	for _, status := range []int{404, 410} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			err := downloadRuntimeSourceWith(context.Background(), r, "fixed-source", func(_ context.Context, url, sha, dst string, l sourceDownloadLimits) error {
				calls++
				if dst != "fixed-source" || sha != r.SHA256 || l.BodyIdle != 45*time.Second {
					t.Fatal("identity or idle policy changed")
				}
				if calls == 1 {
					if url != r.URL || l.Total != 20*time.Minute {
						t.Fatal("primary budget changed")
					}
					return sourceHTTPError{Status: status}
				}
				if calls != 2 || url != runtimecatalog.SourceArchiveURL(r) || l.Total != 20*time.Minute {
					t.Fatal("unreviewed fallback/budget")
				}
				return nil
			})
			if err != nil || calls != 2 {
				t.Fatalf("fallback: calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestRuntimeSourceExtendedBudgetBoundToExactApacheArchive(t *testing.T) {
	apache, _ := runtimecatalog.Find("apache-2.4.68")
	archive := runtimecatalog.SourceArchiveURL(apache)
	for _, bad := range []struct{ url, digest string }{
		{apache.URL, apache.SHA256},
		{archive + "?other=1", apache.SHA256},
		{archive, strings.Repeat("1", 64)},
		{"https://example.invalid/httpd-2.4.68.tar.gz", apache.SHA256},
	} {
		err := downloadVerifiedWithLimits(context.Background(), bad.url, bad.digest,
			filepath.Join(t.TempDir(), "source.tar.gz"), sourceDownloadLimits{Total: 25 * time.Minute, BodyIdle: 45 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "固定有界范围") {
			t.Fatalf("unreviewed URL or digest inherited Apache budget: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := downloadVerifiedWithLimits(ctx, archive, apache.SHA256,
		filepath.Join(t.TempDir(), "source.tar.gz"), sourceDownloadLimits{Total: 25 * time.Minute, BodyIdle: 45 * time.Second})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("official fixed archive budget or cancellation changed: %v", err)
	}
}

func TestRuntimeSourceDownloadNoUntrustedFallback(t *testing.T) {
	r, _ := runtimecatalog.Find(runtimecatalog.ApacheCurrentID)
	for _, failure := range []error{nil, sourceHTTPError{Status: 403}, sourceHTTPError{Status: 429}, sourceHTTPError{Status: 500}, sourceHTTPError{Status: 503}, context.DeadlineExceeded, context.Canceled, x509.UnknownAuthorityError{}, errors.New("源码 SHA-256 不匹配"), io.ErrUnexpectedEOF} {
		t.Run(fmt.Sprintf("%T-%v", failure, failure), func(t *testing.T) {
			calls := 0
			err := downloadRuntimeSourceWith(context.Background(), r, "fixed-source", func(context.Context, string, string, string, sourceDownloadLimits) error { calls++; return failure })
			if calls != 1 || err != failure {
				t.Fatalf("non-relocation error changed: calls=%d err=%v", calls, err)
			}
		})
	}
	// This tests relocation policy for an approved fresh PHP download, not
	// permission to download one of the retained affected source identities.
	php := runtimecatalog.PHPReleases()[0]
	calls := 0
	err := downloadRuntimeSourceWith(context.Background(), php, "fixed-source", func(context.Context, string, string, string, sourceDownloadLimits) error {
		calls++
		return sourceHTTPError{Status: 404}
	})
	if calls != 1 || err == nil {
		t.Fatal("Apache archive policy escaped into PHP")
	}
}

func TestRuntimeSourceDownloadCancelledBeforeOrBetweenRequests(t *testing.T) {
	r, _ := runtimecatalog.Find(runtimecatalog.ApacheCurrentID)
	for _, before := range []bool{false, true} {
		t.Run(fmt.Sprint(before), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if before {
				cancel()
			}
			calls := 0
			err := downloadRuntimeSourceWith(ctx, r, "fixed-source", func(context.Context, string, string, string, sourceDownloadLimits) error {
				calls++
				cancel()
				return sourceHTTPError{Status: 404}
			})
			want := 1
			if before {
				want = 0
			}
			if !errors.Is(err, context.Canceled) || calls != want {
				t.Fatalf("cancelled source contacted again: %d %v", calls, err)
			}
		})
	}
}

func TestPHPSourceResponseTimeoutRetriesOnlySamePinnedRequest(t *testing.T) {
	r, _ := runtimecatalog.Find("php-8.2.35")
	timeout := sourceResponseTimeout{cause: errors.New("TLS handshake timeout")}
	for _, tt := range []struct {
		name      string
		err       error
		second    error
		cancel    bool
		wantCalls int
		want      error
	}{
		{"first TLS timeout", timeout, nil, false, 2, nil},
		{"repeat TLS timeout is terminal", timeout, timeout, false, 2, timeout},
		{"request cancelled", timeout, nil, true, 1, context.Canceled},
		{"certificate failure", x509.UnknownAuthorityError{}, nil, false, 1, x509.UnknownAuthorityError{}},
		{"interrupted body", io.ErrUnexpectedEOF, nil, false, 1, io.ErrUnexpectedEOF},
		{"idle body", errRuntimeSourceBodyIdle, nil, false, 1, errRuntimeSourceBodyIdle},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			err := downloadRuntimeSourceWith(ctx, r, "private-stage", func(_ context.Context, url, sha, dst string, limits sourceDownloadLimits) error {
				calls++
				if url != r.URL || sha != r.SHA256 || dst != "private-stage" || limits != (sourceDownloadLimits{8 * time.Minute, 45 * time.Second}) {
					t.Fatal("original download identity or limit changed")
				}
				if calls > 1 {
					return tt.second
				}
				if tt.cancel {
					cancel()
				}
				return tt.err
			})
			if calls != tt.wantCalls || !errors.Is(err, tt.want) {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestRuntimeSourceDownloadRejectsChangedCatalogueBeforeNetwork(t *testing.T) {
	r, _ := runtimecatalog.Find(runtimecatalog.ApacheCurrentID)
	for _, field := range []string{"id", "url", "sha", "version"} {
		t.Run(field, func(t *testing.T) {
			wrong := r
			switch field {
			case "id":
				wrong.ID = "unknown"
			case "url":
				wrong.URL = "https://unreviewed.example/source"
			case "sha":
				wrong.SHA256 = strings.Repeat("0", 64)
			case "version":
				wrong.Version = "999"
			}
			calls := 0
			err := downloadRuntimeSourceWith(context.Background(), wrong, "fixed-source", func(context.Context, string, string, string, sourceDownloadLimits) error { calls++; return nil })
			if err == nil || calls != 0 {
				t.Fatal("unreviewed source reached network")
			}
		})
	}
}

func runtimeSourceTestDigest(data []byte) string {
	b := sha256.Sum256(data)
	return hex.EncodeToString(b[:])
}

func TestRuntimeSourceDownloadSlowProgressStillVerifiesEveryByte(t *testing.T) {
	data := []byte("exact-reviewed-source")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, b := range data {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := w.Write([]byte{b}); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	start := time.Now()
	err := downloadVerifiedWithLimits(context.Background(), server.URL, runtimeSourceTestDigest(data), dst, sourceDownloadLimits{Total: 2 * time.Second, BodyIdle: 120 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(data) || time.Since(start) < 300*time.Millisecond {
		t.Fatal("slow body was not actually streamed")
	}
	st, _ := os.Stat(dst)
	if st.Mode().Perm() != 0600 {
		t.Fatal("source cache not private")
	}
}

func TestRuntimeSourceDownloadNoProgressAndPartialProgressFailClosed(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprint(partial), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if partial {
					w.Write([]byte("partial"))
				} else {
					w.WriteHeader(200)
				}
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer server.Close()
			dst := filepath.Join(t.TempDir(), "source")
			start := time.Now()
			err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: 2 * time.Second, BodyIdle: 70 * time.Millisecond})
			if !errors.Is(err, errRuntimeSourceBodyIdle) || time.Since(start) > time.Second {
				t.Fatalf("idle did not stop bounded body read: %v", err)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("incomplete download reached published cache", err)
			}
			pending, err := filepath.Glob(dst + ".pending-*")
			if err != nil || len(pending) != 1 {
				t.Fatal("private partial evidence absent", pending, err)
			}
			got, err := os.ReadFile(pending[0])
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if partial {
				want = "partial"
			}
			if string(got) != want {
				t.Fatal("original partial evidence lost")
			}
		})
	}
}

func TestRuntimeSourceDownloadTotalBudgetEvenWithContinuousProgress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			if _, err := w.Write([]byte("progress")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Millisecond):
			}
		}
	}))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	start := time.Now()
	err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: 120 * time.Millisecond, BodyIdle: 80 * time.Millisecond})
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || errors.Is(err, errRuntimeSourceBodyIdle) || time.Since(start) > time.Second {
		t.Fatalf("continuous progress escaped total deadline: %v", err)
	}
}

func TestRuntimeSourceDownloadDigestMismatchHasNoSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("wrong-source")) }))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: time.Second, BodyIdle: 500 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("unverified source was accepted: %v", err)
	}
}

func TestRuntimeSourceDownloadResponseTimeoutDoesNotCreateFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Accept the request, but never send response headers.
		<-r.Context().Done()
	}))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: 120 * time.Millisecond, BodyIdle: 80 * time.Millisecond})
	var timedOut sourceResponseTimeout
	if !errors.As(err, &timedOut) {
		t.Fatalf("a response timeout was not distinguished from a body failure: %v", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a response timeout created a source file")
	}
}

func TestRuntimeSourceDownloadStrictTLSBeforeCreatingSource(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("untrusted certificate")) }))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: time.Second, BodyIdle: 500 * time.Millisecond})
	var authority x509.UnknownAuthorityError
	if !errors.As(err, &authority) {
		t.Fatalf("strict TLS missing: %v", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("untrusted TLS created a source file")
	}
}

func TestRuntimeSourceDownloadRedirectCannotChooseOtherHostOrDowngrade(t *testing.T) {
	for _, target := range []string{"http://archive.apache.org/dist/httpd/source.tar.gz", "https://unreviewed.example/source.tar.gz"} {
		t.Run(target, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, 302) }))
			defer server.Close()
			dst := filepath.Join(t.TempDir(), "source")
			err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: time.Second, BodyIdle: 500 * time.Millisecond})
			if err == nil || !strings.Contains(err.Error(), "重定向超出允许来源") {
				t.Fatalf("redirect policy escaped: %v", err)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("rejected redirect created source")
			}
		})
	}
}

func TestRuntimeSourceDownloadRejectsInvalidBudgetsBeforeNetwork(t *testing.T) {
	limits := []sourceDownloadLimits{{}, {Total: 21 * time.Minute, BodyIdle: time.Second}, {Total: time.Second, BodyIdle: 46 * time.Second}, {Total: -time.Second, BodyIdle: time.Second}}
	for _, limit := range limits {
		if err := downloadVerifiedWithLimits(context.Background(), "https://unused.example/source", strings.Repeat("0", 64), filepath.Join(t.TempDir(), "source"), limit); err == nil {
			t.Fatal("unbounded transfer budget accepted")
		}
	}
}

func TestRuntimeSourceDownloadBodyCapacityStillBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		block := make([]byte, 64<<10)
		for i := 0; i < 1025; i++ {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	dst := filepath.Join(t.TempDir(), "source")
	err := downloadVerifiedWithLimits(context.Background(), server.URL, strings.Repeat("0", 64), dst, sourceDownloadLimits{Total: 10 * time.Second, BodyIdle: time.Second})
	if err == nil || !strings.Contains(err.Error(), "超过限制") {
		t.Fatalf("body byte bound missing: %v", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("oversized download published", err)
	}
	pending, err := filepath.Glob(dst + ".pending-*")
	if err != nil || len(pending) != 1 {
		t.Fatal("private capacity evidence absent", pending, err)
	}
	st, err := os.Stat(pending[0])
	if err != nil || st.Size() != 64*1024*1024+1 || st.Mode().Perm() != 0600 {
		t.Fatal("size was not actually bounded or evidence not private", err)
	}
}

func TestRuntimeSourceDownloadCurrentApacheBudgetDoesNotEscapeAdmission(t *testing.T) {
	for _, r := range []runtimecatalog.Release{runtimecatalog.PHPReleases()[0], runtimecatalog.Nginx[0]} {
		calls := 0
		err := downloadRuntimeSourceWith(context.Background(), r, "fixed-source", func(_ context.Context, url, digest, dst string, l sourceDownloadLimits) error {
			calls++
			if url != r.URL || digest != r.SHA256 || dst != "fixed-source" || l.Total != 8*time.Minute || l.BodyIdle != 45*time.Second {
				t.Fatal("ordinary reviewed source budget or identity changed")
			}
			return nil
		})
		if err != nil || calls != 1 {
			t.Fatal(calls, err)
		}
	}
	legacy, _ := runtimecatalog.Find(runtimecatalog.ApacheLegacyID)
	calls := 0
	err := downloadRuntimeSourceWith(context.Background(), legacy, "must-not-create", func(context.Context, string, string, string, sourceDownloadLimits) error { calls++; return nil })
	if err == nil || calls != 0 {
		t.Fatal("legacy Apache was readmitted", calls, err)
	}
}
