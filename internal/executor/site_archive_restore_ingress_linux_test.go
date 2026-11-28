//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalArchiveRestoreWaitsForExactIngressAfterReload(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch attempts.Add(1) {
		case 1:
			w.WriteHeader(404) // The old worker has no restored virtual host.
		case 2:
			_, _ = w.Write([]byte("old-generation")) // A generic 200 is insufficient.
		default:
			_, _ = w.Write([]byte("exact-original-generation"))
		}
	}))
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	defer client.CloseIdleConnections()
	if err := waitArchiveRestoreIngress(context.Background(), func(ctx context.Context) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || string(body) != "exact-original-generation" {
			return errors.New("restored ingress is not ready")
		}
		return nil
	}); err != nil || attempts.Load() != 3 {
		t.Fatal("did not wait for the exact generation", attempts.Load(), err)
	}
}

func TestNormalArchiveRestoreIngressCancellationRetainsFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	n := 0
	err := waitArchiveRestoreIngress(ctx, func(context.Context) error { n++; return errors.New("wrong original generation") })
	if !errors.Is(err, context.DeadlineExceeded) || n != 1 {
		t.Fatal("cancelled restore ingress probe retried or succeeded", n, err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	err = waitArchiveRestoreIngress(ctx, func(context.Context) error { t.Fatal("cancelled before probe"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context lost", err)
	}
}

func TestNormalArchiveRestorePersistentWrongIngressRemainsFailure(t *testing.T) {
	wrong := errors.New("wrong original generation")
	n := 0
	err := waitArchiveRestoreIngress(context.Background(), func(context.Context) error { n++; return wrong })
	if !errors.Is(err, wrong) || n != 20 {
		t.Fatal("persistent wrong generation was accepted or probed without bounds", n, err)
	}
}
