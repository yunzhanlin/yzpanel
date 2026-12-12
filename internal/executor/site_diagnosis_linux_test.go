//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSiteDiagnosisPathStaysOnOwnedIngress(t *testing.T) {
	for input, want := range map[string]string{"": "/", "/": "/", "/products/": "/products/", "/中文/文章": "/中文/文章"} {
		if got, err := diagnosisPath(input); err != nil || got != want {
			t.Errorf("valid path %q got %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"https://foreign.example/", "//foreign.example", "/a?token=secret", "/a#fragment",
		"/a%2fb", "/a/../b", "/a/./b", "/a\\b", "/a\nb", "/__panel_health_external", "/" + strings.Repeat("a", 512)} {
		if got, err := diagnosisPath(input); err == nil || got != "" {
			t.Errorf("unsafe path %q was accepted", input)
		}
	}
}

func TestSiteDiagnosisDNSUsesLocalResolverAndDistinguishesFailures(t *testing.T) {
	real := diagnosisDNS(t.Context(), "localhost")
	addresses, ok := real["addresses"].([]string)
	if real["verdict"] != "pass" || !ok || len(addresses) == 0 {
		t.Fatal("local native resolution did not return addresses", real)
	}
	for _, addr := range addresses {
		if ip := net.ParseIP(addr); ip == nil || !ip.IsLoopback() {
			t.Fatal("localhost was not resolved to a loopback address")
		}
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{&net.DNSError{IsNotFound: true}, "no-address"},
		{&net.DNSError{Err: "server misbehaving"}, "resolver-error"},
		{nil, "no-address"},
	} {
		got := diagnosisDNSResult(nil, 25*time.Millisecond, tc.err)
		if got["verdict"] != "fail" || got["reason_code"] != tc.want || got["dns_ms"] != int64(25) {
			t.Fatal("DNS failure was not classified", got)
		}
	}
}

func TestSiteDiagnosisManagedIngressNative(t *testing.T) {
	id := os.Getenv("PANEL_SITE_DIAGNOSIS_NATIVE_ID")
	if id == "" {
		t.Skip("disposable managed PHP site required")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("root and an exact managed site identity are required")
	}
	service := New(Config{SitesDir: "/srv/panel/sites", NginxBin: "/usr/sbin/nginx"})
	for _, probe := range []struct {
		path, verdict string
		code          int
	}{{"/process.php", "pass", 200}, {"/site-diagnosis-not-found-c97", "fail", 404}} {
		value, err := service.moduleDiagnosis(context.Background(), core.AppModuleInput{SiteID: id, Path: probe.path, DiagnosisSymptom: "not-found"})
		if err != nil {
			t.Fatal(err)
		}
		report := value.(map[string]any)
		if report["site_id"] != id || report["domain"] != "c95-control.example.test" || report["path"] != probe.path {
			t.Fatal("diagnosis did not resolve the owned fixture")
		}
		checks := report["checks"].(map[string]map[string]any)
		if checks["binding"]["verdict"] != "pass" || checks["nginx"]["verdict"] != "pass" ||
			checks["http"]["status"] != probe.code || checks["http"]["verdict"] != probe.verdict {
			t.Fatalf("real ingress results differ: %v", checks)
		}
	}
	value, err := service.moduleDiagnosisBatch(context.Background(), core.AppModuleInput{
		SiteIDs: []string{id, strings.Repeat("0", 32)}, Path: "/process.php",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var batch struct {
		Diagnoses []struct {
			SiteID string         `json:"site_id"`
			Report map[string]any `json:"report"`
			Error  string         `json:"error"`
		} `json:"diagnoses"`
	}
	if err := json.Unmarshal(raw, &batch); err != nil || len(batch.Diagnoses) != 2 ||
		batch.Diagnoses[0].SiteID != id || batch.Diagnoses[0].Report["domain"] != "c95-control.example.test" ||
		batch.Diagnoses[1].Error == "" || batch.Diagnoses[1].Report != nil {
		t.Fatal("batch did not retain the successful report alongside a site failure", err)
	}
	if _, err := service.moduleDiagnosisBatch(context.Background(), core.AppModuleInput{SiteIDs: []string{id, id}}); err == nil {
		t.Fatal("batch accepted a duplicate site")
	}
}

func TestSiteDiagnosisNginxReportsNativeResultAndEarlierDeadline(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, command, verdict, reason string
		deadline                       time.Duration
	}{
		{name: "success", command: "exit 0", verdict: "pass", deadline: 5 * time.Second},
		{name: "syntax-error", command: "exit 1", verdict: "fail", deadline: 5 * time.Second},
		{name: "deadline", command: "exec sleep 5", verdict: "warn", reason: "timeout", deadline: 150 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testService(t, func(context.Context, string, ...string) (string, error) {
				t.Fatal("ordinary command runner used")
				return "", nil
			})
			s.Config.RunWait = func(ctx context.Context, wait time.Duration, binary string, args ...string) (string, error) {
				if binary != s.Config.NginxBin || strings.Join(args, " ") != "-t -c "+s.Config.NginxConf {
					t.Fatalf("unexpected Nginx invocation: %s %v", binary, args)
				}
				return RunCommandWithTimeout(ctx, wait, sh, "-c", tc.command)
			}
			ctx, cancel := context.WithTimeout(context.Background(), tc.deadline)
			defer cancel()
			got := s.diagnoseNginxConfig(ctx)
			reason, _ := got["reason_code"].(string)
			if got["verdict"] != tc.verdict || got["ok"] != (tc.verdict == "pass") || reason != tc.reason {
				t.Fatalf("unexpected diagnosis: %v", got)
			}
		})
	}
}

func TestSiteDiagnosisPrioritizesRelatedChecksAndLabelsHTTPFailures(t *testing.T) {
	ordered, err := diagnosisOrder("https")
	if err != nil || len(ordered) != 6 || ordered[0] != "tls_certificate" {
		t.Fatal(ordered, err)
	}
	if _, err := diagnosisOrder("unknown"); err == nil {
		t.Fatal("unknown symptom was accepted")
	}
	for _, check := range []struct {
		status  int
		elapsed int64
		verdict string
	}{
		{http.StatusOK, 20, "pass"},
		{http.StatusOK, 1500, "warn"},
		{http.StatusMovedPermanently, 20, "warn"},
		{http.StatusForbidden, 20, "fail"},
		{http.StatusNotFound, 20, "fail"},
		{http.StatusBadGateway, 20, "fail"},
		{http.StatusServiceUnavailable, 20, "fail"},
		{http.StatusGatewayTimeout, 20, "fail"},
	} {
		got := diagnosisHTTPResult(check.status, check.elapsed, nil)
		if got["verdict"] != check.verdict || got["status"] != check.status || got["response_ms"] != check.elapsed ||
			got["ok"] != (check.verdict == "pass") || got["detail"] == "" {
			t.Errorf("unexpected result for HTTP %d: %v", check.status, got)
		}
	}
}

func TestSiteDiagnosisTLSUsesVerifiedHandshakeAndReportsSpecificFailure(t *testing.T) {
	now := time.Now()
	const name = "diagnosis.example.test"
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Diagnosis Test CA"},
		NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(ca)

	for _, tc := range []struct {
		label, host, reason, verdict string
		before, after                time.Duration
		untrusted                    bool
	}{
		{"valid", name, "", "pass", -time.Hour, 32 * 24 * time.Hour, false},
		{"renewal", name, "", "warn", -time.Hour, 4 * time.Hour, false},
		{"mismatch", "other.example.test", "hostname-mismatch", "fail", -time.Hour, 48 * time.Hour, false},
		{"chain", name, "untrusted-chain", "fail", -time.Hour, 48 * time.Hour, true},
		{"expired", name, "certificate-expired", "fail", -48 * time.Hour, -time.Hour, false},
		{"future", name, "certificate-not-yet-valid", "fail", time.Hour, 48 * time.Hour, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(2), DNSNames: []string{name},
				NotBefore: now.Add(tc.before), NotAfter: now.Add(tc.after),
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Close() })
			sni := make(chan string, 1)
			go func() {
				conn, err := server.Accept()
				if err != nil {
					sni <- ""
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				peer := conn.(*tls.Conn)
				_ = peer.Handshake()
				sni <- peer.ConnectionState().ServerName
			}()
			roots := trusted
			if tc.untrusted {
				roots = x509.NewCertPool()
			}
			result := diagnosisTLSProbe(t.Context(), server.Addr().String(), &tls.Config{
				ServerName: tc.host, RootCAs: roots, MinVersion: tls.VersionTLS12,
			})
			select {
			case actual := <-sni:
				if actual != tc.host {
					t.Fatalf("unexpected SNI: %q", actual)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("TLS fixture did not finish")
			}
			if result["verdict"] != tc.verdict || result["valid"] != (tc.verdict != "fail") {
				t.Fatalf("unexpected verification result: %v", result)
			}
			if tc.reason != "" {
				if result["reason_code"] != tc.reason || result["issuer"] != nil || result["error"] != nil {
					t.Fatalf("unsafe or incorrect failure result: %v", result)
				}
			} else if result["tls_version"] != "TLS 1.2" || result["issuer"] != "CN=Diagnosis Test CA" ||
				result["not_before"] == nil || result["not_after"] == nil {
				t.Fatalf("verified TLS metadata missing: %v", result)
			}
		})
	}

	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	result := diagnosisTLSProbe(ctx, listener.Addr().String(), &tls.Config{
		ServerName: name, RootCAs: trusted, MinVersion: tls.VersionTLS12,
	})
	if result["valid"] != false || result["reason_code"] != "timeout" {
		t.Fatalf("unexpected TLS timeout result: %v", result)
	}
}

func TestSiteDiagnosisApacheListenerChecksExactSocket(t *testing.T) {
	root := t.TempDir()
	proc := root + "/proc/4242/fd"
	if err := os.MkdirAll(proc, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[5791]", proc+"/4"); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	valid := `LISTEN 0 511 127.0.0.1:19080 0.0.0.0:* users:(("httpd",pid=4243,fd=4),("httpd",pid=4242,fd=4)) ino:5791 sk:5`
	if !s.apacheOwnsDiagnosisListener(valid, "4242") {
		t.Fatal("the process holding the exact loopback listener was omitted")
	}
	for _, unrelated := range []string{
		strings.Replace(valid, "ino:5791", "ino:5792", 1),
		strings.Replace(valid, "4242,fd=4", "4242,fd=7", 1),
		strings.Replace(valid, "4242,fd=4", "14242,fd=4", 1),
		strings.Replace(valid, "127.0.0.1", "0.0.0.0", 1),
		strings.Replace(valid, "LISTEN", "ESTAB", 1),
	} {
		if s.apacheOwnsDiagnosisListener(unrelated, "4242") {
			t.Errorf("unrelated socket accepted: %s", unrelated)
		}
	}
}

func TestSiteDiagnosisApacheNative(t *testing.T) {
	id, domain := os.Getenv("PANEL_SITE_DIAGNOSIS_APACHE_NATIVE_ID"), os.Getenv("PANEL_SITE_DIAGNOSIS_APACHE_NATIVE_DOMAIN")
	if id == "" || domain == "" {
		t.Skip("disposable managed Apache site required")
	}
	if os.Geteuid() != 0 || !core.ValidID(id) || !core.ValidDomain(domain) {
		t.Fatal("root and the managed Apache site identity are required")
	}
	s := New(Config{SitesDir: "/srv/panel/sites", NginxBin: "/usr/sbin/nginx"})
	input := core.AppModuleInput{SiteID: id, Path: "/c104.txt", DiagnosisApacheSites: map[string]string{id: domain}}
	value, err := s.moduleDiagnosis(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	report := value.(map[string]any)
	checks := report["checks"].(map[string]map[string]any)
	for _, key := range []string{"binding", "http", "apache_config", "apache_listener"} {
		if checks[key]["verdict"] != "pass" {
			t.Errorf("%s: %v", key, checks[key])
		}
	}
	input.DiagnosisApacheSites[id] = "unrelated.example.test"
	if _, err = s.moduleDiagnosis(context.Background(), input); err == nil {
		t.Fatal("site marker mismatch was accepted")
	}
	input.DiagnosisApacheSites = nil
	value, err = s.moduleDiagnosis(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	checks = value.(map[string]any)["checks"].(map[string]map[string]any)
	if checks["apache_config"] != nil || checks["apache_listener"] != nil {
		t.Fatal("the legacy report contains new Apache checks")
	}
}

func TestSiteDiagnosisManagedHTTPSRedirectNative(t *testing.T) {
	if os.Getenv("PANEL_SITE_DIAGNOSIS_HTTPS_NATIVE") != "owned-isolated" {
		t.Skip("requires a disposable Linux guest and an isolated network namespace")
	}
	parent, parentErr := os.Readlink("/proc/1/ns/net")
	current, currentErr := os.Readlink("/proc/self/ns/net")
	if os.Geteuid() != 0 || parentErr != nil || currentErr != nil || parent == current {
		t.Fatal("expected root in an isolated network namespace")
	}
	material := executorCertificate(t)
	if _, err := (certificateFS{root: certificateRoot}).install(material); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(certificateRoot, material.ID)
	t.Cleanup(func() {
		if err := os.RemoveAll(certDir); err != nil {
			t.Error(err)
		}
	})
	site := core.Site{ID: core.ID(), Domain: "tls.localhost"}
	site.Settings.TLS = &core.SiteTLS{CertificateID: material.ID, Redirect: true}
	identity := siteHealthBody(site)
	root := t.TempDir()
	config := fmt.Sprintf(`pid %s;
error_log stderr;
events {}
http {
  access_log off;
  server {
    listen 127.0.0.1:19101;
    server_name tls.localhost;
    location = %s { add_header X-Panel-Config "%s"; return 200 "%s"; }
    location = /other-origin { return 301 https://other-origin.invalid/other-origin; }
    location = /unexpected-plain { return 200 "plain"; }
    location /public-found { return 301 https://$host$request_uri; }
    location / { return 301 https://$host:19102$request_uri; }
  }
  server {
    listen 127.0.0.1:19102 ssl;
    server_name tls.localhost;
    ssl_certificate %s/chain.pem;
    ssl_certificate_key %s/key.pem;
    location = %s { add_header X-Panel-Config "%s"; return 200 "%s"; }
    location / { return 404; }
    location /found { return 200 "secure application"; }
    location /public-found { return 200 "standard HTTPS port"; }
  }
}`, filepath.Join(root, "nginx.pid"), siteHealthPath(site), core.Hash(identity), identity,
		certDir, certDir, siteHealthPath(site), core.Hash(identity), identity)
	configPath := filepath.Join(root, "nginx.conf")
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	nginx := exec.CommandContext(t.Context(), "/usr/sbin/nginx", "-p", root, "-c", configPath, "-g", "daemon off; master_process off;")
	nginx.Stderr = os.Stderr
	if err := nginx.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nginx.Process.Kill(); _ = nginx.Wait() })
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	for {
		health, _, err := diagnosisHTTP(ctx, client, site.Domain, siteHealthPath(site), false)
		if err == nil && diagnosisHealthIdentity(health, site.ID) == identity {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("isolated Nginx site did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	for _, check := range []struct {
		path, verdict string
		status        int
		checkedHTTPS  bool
	}{
		{"/found", "pass", 200, true},
		{"/found/中文", "pass", 200, true},
		{"/missing", "fail", 404, true},
		{"/other-origin", "fail", 301, false},
		{"/unexpected-plain", "fail", 200, false},
	} {
		result := diagnosisSiteHTTP(ctx, client, site, check.path, identity)
		if result["verdict"] != check.verdict || result["status"] != check.status ||
			(result["response_protocol"] == "HTTPS") != check.checkedHTTPS ||
			(result["redirect_status"] == 301) != check.checkedHTTPS {
			t.Errorf("%s: %v", check.path, result)
		}
	}
	if got := diagnosisSiteHTTP(ctx, client, site, "/found", ""); got["verdict"] != "warn" || got["status"] != 301 {
		t.Errorf("unverified HTTP binding did not stop the follow-up: %v", got)
	}
	if got := diagnosisSiteHTTP(ctx, client, site, "/found", "changed"); got["verdict"] != "fail" ||
		got["status"] != nil || got["redirect_status"] != 301 {
		t.Errorf("mismatched HTTPS site identity was accepted: %v", got)
	}
	site.Settings.PublicIngress = true
	if got := diagnosisSiteHTTP(ctx, client, site, "/public-found", identity); got["verdict"] != "pass" ||
		got["status"] != 200 || got["redirect_status"] != 301 {
		t.Errorf("managed redirect to standard HTTPS port did not work: %v", got)
	}
	site.Settings.TLS = nil
	if got := diagnosisSiteHTTP(ctx, client, site, "/found", identity); got["verdict"] != "warn" || got["status"] != 301 {
		t.Errorf("legacy app behavior changed: %v", got)
	}
	t.Log("real Nginx returned initial 301, verified HTTPS 200/404, and preserved the non-managed redirect boundary")
}
