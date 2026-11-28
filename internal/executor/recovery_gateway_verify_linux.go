//go:build linux

package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"strconv"
	"time"
)

// During a protected restore the gateway must expose only the capability GET.
// A restoring response is never substituted for a healthy administrator API.
func verifyRecoveryGateway(ctx context.Context, v core.PanelAccess, id, token string) error {
	if !core.ValidID(id) || !core.ValidRecoveryProgressToken(token) {
		return errors.New("invalid recovery gateway proof")
	}
	probe := func(client *http.Client, base, prefix string, bare bool) error {
		request := func(path string) (*http.Response, error) {
			r, e := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
			if e != nil {
				return nil, e
			}
			return client.Do(r)
		}
		paths := []string{prefix + "/api/login", prefix + "/api/health", prefix + "/api/recovery-progress/" + id + "/" + core.Hash(token)}
		if bare {
			paths = append(paths, "/", "/api/health", "/wrong-entry/")
		}
		for _, path := range paths {
			r, e := request(path)
			if e != nil {
				return errors.New("recovery gateway rejection probe failed")
			}
			r.Body.Close()
			if r.StatusCode != 404 {
				return errors.New("recovery gateway admitted a normal or unauthorized endpoint")
			}
		}
		r, e := request(prefix + "/api/recovery-progress/" + id + "/" + token)
		if e != nil {
			return errors.New("recovery gateway progress probe failed")
		}
		defer r.Body.Close()
		var status core.RecoveryRunStatus
		if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" || len(r.Cookies()) != 0 || json.NewDecoder(io.LimitReader(r.Body, 16385)).Decode(&status) != nil || !core.ValidRecoveryRunStatus(status) || status.ID != id {
			return errors.New("recovery gateway did not expose the bounded authorized read-only status")
		}
		return nil
	}
	if v.HTTPEnabled {
		transport := &http.Transport{Proxy: nil}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		defer client.CloseIdleConnections()
		if e := probe(client, "http://"+net.JoinHostPort(v.HTTPIP, strconv.Itoa(v.HTTPPort)), "/"+v.HTTPEntry, true); e != nil {
			return e
		}
	}
	if v.HTTPSEnabled {
		cert, e := LoadCertificate(v.CertificateID)
		if e != nil {
			return e
		}
		if e = cert.ValidateDomains(v.Domain, nil, time.Now()); e != nil {
			return e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cert.PEM)) {
			return errors.New("recovery gateway certificate trust is unavailable")
		}
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{ServerName: v.Domain, RootCAs: pool, MinVersion: tls.VersionTLS12}, DialContext: func(c context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(c, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(v.Port)))
		}}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		defer client.CloseIdleConnections()
		if e = probe(client, "https://"+net.JoinHostPort(v.Domain, strconv.Itoa(v.Port)), "", false); e != nil {
			return e
		}
	}
	return nil
}
