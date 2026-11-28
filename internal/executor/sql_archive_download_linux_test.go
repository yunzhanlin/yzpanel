//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/runtimecatalog"
)

func TestSQLArchiveRangesResumeInterruptedResponse(t *testing.T) {
	data := bytes.Repeat([]byte("ranged-prefix"), 8192)
	var mu sync.Mutex
	var ranges []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var lo, hi int
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &lo, &hi)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", lo, hi, len(data)))
		w.Header().Set("Content-Length", fmt.Sprint(hi-lo+1))
		w.WriteHeader(206)
		if hi == 0 {
			w.Write(data[:1])
			return
		}
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range"))
		attempt := len(ranges)
		mu.Unlock()
		if attempt <= 2 {
			// Ending a response before Content-Length produces unexpected EOF.
			w.Write(data[lo : lo+(hi-lo+1)/2])
			return
		}
		w.Write(data[lo : hi+1])
	}))
	defer server.Close()
	output := filepath.Join(t.TempDir(), "archive")
	if err := downloadOfficialArchiveRanges(context.Background(), server.Client(), sqlArchiveFixtureRelease(server.URL, data), output, 1024*1024); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatal("complete digest-verified content", err)
	}
	want := []string{
		fmt.Sprintf("bytes=0-%d", len(data)-1),
		fmt.Sprintf("bytes=%d-%d", len(data)/2, len(data)-1),
		fmt.Sprintf("bytes=%d-%d", len(data)*3/4, len(data)-1),
	}
	if fmt.Sprint(ranges) != fmt.Sprint(want) {
		t.Fatalf("retry redownloaded prefix: got %v want %v", ranges, want)
	}
}

func TestSQLArchiveMariaDBSmallChunks(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 3*1024*1024)
	var oversized atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var lo, hi int
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &lo, &hi)
		if hi-lo+1 > 1024*1024 {
			oversized.Store(true)
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", lo, hi, len(data)))
		w.WriteHeader(206)
		w.Write(data[lo : hi+1])
	}))
	defer server.Close()
	r := sqlArchiveFixtureRelease(server.URL, data)
	r.Family = "mariadb"
	if err := downloadOfficialArchiveRanges(context.Background(), server.Client(), r, filepath.Join(t.TempDir(), "archive"), 1024*1024*1024); err != nil || oversized.Load() {
		t.Fatal("MariaDB chunk bound", err)
	}
}

func TestMariaDBOfficialRangeDownloadAcceptance(t *testing.T) {
	output := os.Getenv("PANEL_MARIADB_DOWNLOAD_ACCEPTANCE_OUTPUT")
	if os.Geteuid() != 0 || output == "" {
		t.Skip("explicit Root official-download acceptance only")
	}
	if !filepath.IsAbs(output) || filepath.Clean(output) != output {
		t.Fatal("invalid output")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("acceptance output already exists")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	parent.Close()
	r, ok := runtimecatalog.Find("mariadb-11.4.13")
	if !ok {
		t.Fatal("official pinned release unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := mariadbDownload(ctx, r, output); err != nil {
		t.Fatal(err)
	}
	if !hashArchive(output, r.SHA256) {
		t.Fatal("official digest mismatch")
	}
	t.Logf("official ranged archive verified with pinned SHA-256 %s", r.SHA256)
}

func sqlArchiveFixtureRelease(url string, data []byte) runtimecatalog.Release {
	sum := sha256.Sum256(data)
	return runtimecatalog.Release{ID: "download-fixture", URL: url, SHA256: hex.EncodeToString(sum[:])}
}

func TestSQLArchiveRangesCompleteAndBoundedConcurrency(t *testing.T) {
	data := bytes.Repeat([]byte("archive-byte-pattern"), 1024*1024)
	var active, peak atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var lo, hi int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &lo, &hi); err != nil || lo < 0 || hi < lo || hi >= len(data) {
			w.WriteHeader(400)
			return
		}
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", lo, hi, len(data)))
		w.WriteHeader(206)
		w.Write(data[lo : hi+1])
	}))
	defer server.Close()
	output := filepath.Join(t.TempDir(), "archive")
	if err := downloadOfficialArchiveRanges(context.Background(), server.Client(), sqlArchiveFixtureRelease(server.URL, data), output, 1024*1024*1024); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(actual, data) || peak.Load() < 2 || peak.Load() > 6 {
		t.Fatal("content or connection limit", peak.Load(), err)
	}
}

func TestSQLArchiveRangesRejectProtocolAndDigestFailures(t *testing.T) {
	data := []byte("exact archive content")
	for _, kind := range []string{"probe_status", "probe_range", "probe_body", "oversize", "range_status", "range_header", "short_body", "extra_body", "digest"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				probe := r.Header.Get("Range") == "bytes=0-0"
				var lo, hi int
				if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &lo, &hi); err != nil {
					w.WriteHeader(400)
					return
				}
				status, total := 206, len(data)
				if probe && kind == "probe_status" || !probe && kind == "range_status" {
					status = 200
				}
				if kind == "oversize" {
					total = 2 * 1024 * 1024
				}
				header := fmt.Sprintf("bytes %d-%d/%d", lo, hi, total)
				if probe && kind == "probe_range" || !probe && kind == "range_header" {
					header = "bytes 1-2/3"
				}
				body := append([]byte(nil), data[lo:hi+1]...)
				if probe && kind == "probe_body" || !probe && kind == "extra_body" {
					body = append(body, 1)
				}
				if !probe && kind == "short_body" {
					body = body[:len(body)-1]
				}
				w.Header().Set("Content-Range", header)
				w.WriteHeader(status)
				w.Write(body)
			}))
			defer server.Close()
			release := sqlArchiveFixtureRelease(server.URL, data)
			if kind == "digest" {
				release.SHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
			}
			if err := downloadOfficialArchiveRanges(context.Background(), server.Client(), release, filepath.Join(t.TempDir(), "archive"), 1024*1024); err == nil {
				t.Fatal("invalid protocol accepted")
			}
		})
	}
}

func TestSQLArchiveRangesCancellationStopsRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") == "bytes=0-0" {
			w.Header().Set("Content-Range", "bytes 0-0/4194304")
			w.WriteHeader(206)
			w.Write([]byte{1})
			return
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := downloadOfficialArchiveRanges(ctx, server.Client(), sqlArchiveFixtureRelease(server.URL, nil), filepath.Join(t.TempDir(), "archive"), 1024*1024*1024)
	if err == nil || ctx.Err() == nil || time.Since(started) > 3*time.Second {
		t.Fatal("cancellation did not stop download", err)
	}
}
