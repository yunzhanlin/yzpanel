//go:build linux

package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWAFProbeWaitsForActualRevision(t *testing.T) {
	started := time.Now()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "panel-waf-check.invalid" {
			t.Error("probe did not select its dedicated virtual host")
		}
		if time.Since(started) < 2500*time.Millisecond {
			_, _ = w.Write([]byte("old-revision"))
		} else {
			_, _ = w.Write([]byte("new-revision"))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForWAFProbe(ctx, server.Client(), server.URL, "new-revision"); err != nil {
		t.Fatal("fast old responses prematurely exhausted the reload deadline", err)
	}
}

func TestWAFProbeRejectsMismatchAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("different-policy"))
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := waitForWAFProbe(ctx, server.Client(), server.URL, "wanted-policy"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unconfirmed rules accepted", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := waitForWAFProbe(ctx, server.Client(), server.URL, "wanted-policy"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled verification continued", err)
	}
}
