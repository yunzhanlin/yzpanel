//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestOpenLiteSpeedListenerRequiresExactLoopbackBindings(t *testing.T) {
	ports := map[string][]composeUpdatePort{
		"8088/tcp": {{HostIP: "127.0.0.1", HostPort: "28288"}},
		"7080/tcp": {{HostIP: "127.0.0.1", HostPort: "28289"}},
	}
	if !matchesOpenLiteSpeedListeners(ports, 28288) {
		t.Fatal("exact loopback ports were refused")
	}
	ports["7081/tcp"] = []composeUpdatePort{{HostIP: "0.0.0.0", HostPort: "28290"}}
	if matchesOpenLiteSpeedListeners(ports, 28288) {
		t.Fatal("accepted additional published ports")
	}
	delete(ports, "7081/tcp")
	ports["7080/tcp"][0].HostIP = "0.0.0.0"
	if matchesOpenLiteSpeedListeners(ports, 28288) {
		t.Fatal("accepted a public WebAdmin listener")
	}
	ports["7080/tcp"][0] = composeUpdatePort{HostIP: "127.0.0.1", HostPort: "28290"}
	if matchesOpenLiteSpeedListeners(ports, 28288) {
		t.Fatal("accepted a different WebAdmin port")
	}
}

func TestOpenLiteSpeedListenerRetainsResponsesWithoutFollowingRedirects(t *testing.T) {
	var calls atomic.Int32
	admin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer admin.Close()
	website := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, admin.URL, http.StatusFound)
	}))
	defer website.Close()
	portOf := func(raw string) int {
		t.Helper()
		address, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(address.Port())
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	if status := probeComposeHTTPListener(context.Background(), portOf(website.URL), false); status.HTTPStatus != http.StatusFound || calls.Load() != 0 {
		t.Fatalf("redirect probe followed the response: %+v, calls=%d", status, calls.Load())
	}
	fingerprint := sha256.Sum256(admin.Certificate().Raw)
	if status := probeComposeHTTPListener(context.Background(), portOf(admin.URL), true); status.HTTPStatus != http.StatusUnauthorized ||
		calls.Load() != 1 || status.TLS == nil || status.TLS.CertificateSHA256 != hex.EncodeToString(fingerprint[:]) ||
		!status.TLS.NotAfter.Equal(admin.Certificate().NotAfter) || !status.TLS.NotBefore.Equal(admin.Certificate().NotBefore) {
		t.Fatalf("HTTPS probe lost the authentication status: %+v, calls=%d", status, calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if status := probeComposeHTTPListener(ctx, portOf(website.URL), false); status.HTTPStatus != 0 {
		t.Fatalf("canceled probe produced a response: %+v", status)
	}
}
