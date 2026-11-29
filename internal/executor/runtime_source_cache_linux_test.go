//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func runtimeSourceCacheTestDigest(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

// A real TLS response is interrupted, then completed. The complete cache must
// survive a later unavailable server without any third network request.
func TestRuntimeSourceInterruptedTLSDownloadThenVerifiedOfflineReuse(t *testing.T) {
	const data = "reviewed runtime source fixture"
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, data[:7])
		case 2:
			_, _ = io.WriteString(w, data)
		default:
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original; transport.CloseIdleConnections() })
	dir := t.TempDir()
	destination := filepath.Join(dir, "source.tar.gz")
	want := runtimeSourceCacheTestDigest(data)
	if err := downloadVerified(context.Background(), server.URL, want, destination); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("incomplete body was not rejected", err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("incomplete source was published", err)
	}
	if err := downloadVerified(context.Background(), server.URL, want, destination); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(destination)
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal("published cache is not private", err)
	}
	if err := downloadVerified(context.Background(), server.URL, want, destination); err != nil {
		t.Fatal("reviewed cache was needlessly redownloaded", err)
	}
	after, _ := os.Stat(destination)
	got, _ := os.ReadFile(destination)
	if requests.Load() != 2 || !sameRuntimeSourceFile(before, after) || string(got) != data {
		t.Fatal("cache was changed or server was contacted again", requests.Load())
	}
}

func TestRuntimeSourceRetainsOldCorruptCacheAndRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "source.tar.gz")
	const old = "original incomplete download"
	if err := os.WriteFile(destination, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(destination)
	want := runtimeSourceCacheTestDigest("reviewed complete archive")
	if cached, err := verifiedRuntimeSourceCache(context.Background(), destination, want); err != nil || cached {
		t.Fatal("corrupt source was reused", cached, err)
	}
	retained, _ := filepath.Glob(destination + ".rejected-*")
	if len(retained) != 1 {
		t.Fatal("old failed input was not retained", retained)
	}
	after, _ := os.Stat(retained[0])
	data, _ := os.ReadFile(retained[0])
	if !sameRuntimeSourceFile(before, after) && (!os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime())) {
		t.Fatal("retained cache identity changed")
	}
	if string(data) != old {
		t.Fatal("retained failed input changed")
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"symlink", "hardlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			switch kind {
			case "symlink":
				if err := os.Symlink(victim, destination); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(victim, destination); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(destination, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := verifiedRuntimeSourceCache(context.Background(), destination, want); err == nil {
				t.Fatal("unsafe cache accepted", kind)
			}
			if err := os.Remove(destination); err != nil {
				t.Fatal(err)
			}
		})
	}
	if data, _ := os.ReadFile(victim); string(data) != "untouched" {
		t.Fatal("foreign source was modified")
	}
}

type runtimeSourceInfiniteReader struct{}

func (runtimeSourceInfiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestRuntimeSourcePublicationRejectsMismatchOverflowAndChangedDestination(t *testing.T) {
	const data = "reviewed runtime archive"
	want := runtimeSourceCacheTestDigest(data)
	for _, kind := range []string{"bad-digest", "mismatch", "overflow", "destination-exists"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			destination := filepath.Join(dir, "source.tar.gz")
			var body io.Reader = strings.NewReader(data)
			digest := want
			switch kind {
			case "bad-digest":
				digest = "not-reviewed"
			case "mismatch":
				digest = strings.Repeat("0", 64)
			case "overflow":
				body = io.LimitReader(runtimeSourceInfiniteReader{}, runtimeSourceMaxBytes+1)
			case "destination-exists":
				if err := os.WriteFile(destination, []byte("unrelated retained input"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := streamVerifiedRuntimeSource(body, digest, destination); err == nil {
				t.Fatal("invalid source was published")
			}
			if kind == "destination-exists" {
				if got, _ := os.ReadFile(destination); string(got) != "unrelated retained input" {
					t.Fatal("destination overwritten")
				}
			} else if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed input became canonical", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := verifiedRuntimeSourceCache(ctx, filepath.Join(t.TempDir(), "source"), want); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored", err)
	}
}

// Cancellation after a complete read is still not permission to publish.
type cancelSourceAtEOF struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelSourceAtEOF) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.cancel()
	}
	return n, err
}
func TestRuntimeSourceCancellationAtEOFNeverPublishes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const data = "complete but cancelled source"
	destination := filepath.Join(t.TempDir(), "source.tar.gz")
	err := streamVerifiedRuntimeSourceWithContext(ctx, cancelSourceAtEOF{strings.NewReader(data), cancel}, runtimeSourceCacheTestDigest(data), destination)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled complete read was accepted", err)
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled source published", err)
	}
	pending, err := filepath.Glob(destination + ".pending-*")
	if err != nil || len(pending) != 1 {
		t.Fatal("original private staged evidence not retained", err, pending)
	}
	info, err := os.Lstat(pending[0])
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("retained stage not private", err)
	}
}
