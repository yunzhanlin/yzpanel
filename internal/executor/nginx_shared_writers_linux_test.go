//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sharedNginxWriterFixture(t *testing.T, fail bool) (*Service, *int) {
	t.Helper()
	checks := 0
	var s *Service
	var balancerServer *http.Server
	var analyticsServer *http.Server
	t.Cleanup(func() {
		if balancerServer != nil {
			balancerServer.Close()
		}
		if analyticsServer != nil {
			analyticsServer.Close()
		}
	})
	s = testService(t, func(_ context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			if strings.Join(args, " ") == "is-active nginx" {
				return "active", nil
			}

			if strings.Join(args, " ") == "show nginx --property=ActiveState,MainPID" {
				return "ActiveState=active\nMainPID=1234\n", nil
			}
			if strings.Join(args, " ") != "reload nginx" {
				t.Fatalf("unexpected service command %v", args)
			}
			main, _ := os.ReadFile(s.Config.NginxConf)
			marker := regexp.MustCompile(`X-Panel-Analytics-Ready ([a-f0-9]{64})`).FindSubmatch(main)
			if len(marker) == 2 && analyticsServer == nil {
				listener, err := net.Listen("unix", s.systemPath("/run/panel-nginx/analytics-ready.sock"))
				if err != nil {
					t.Fatal(err)
				}
				token := string(marker[1])
				analyticsServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodHead || r.URL.Path != analyticsReadyPath {
						t.Error("analytics verification sent a website request")
					}
					w.Header().Set("X-Panel-Analytics-Ready", token)
					w.WriteHeader(204)
				})}
				go analyticsServer.Serve(listener)
			}
			configs, _ := filepath.Glob(filepath.Join(s.Config.ConfDir, "load-balance-*.conf"))
			if len(configs) == 0 && balancerServer != nil {
				balancerServer.Close()
				balancerServer = nil
			} else if len(configs) == 1 && balancerServer == nil {
				b, err := os.ReadFile(configs[0])
				if err != nil {
					t.Fatal(err)
				}
				match := regexp.MustCompile(`listen 127\.0\.0\.1:(\d+)`).FindSubmatch(b)
				if len(match) != 2 {
					t.Fatal("missing listener")
				}
				listener, err := net.Listen("tcp", "127.0.0.1:"+string(match[1]))
				if err != nil {
					t.Fatal(err)
				}
				id := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(configs[0]), "load-balance-"), ".conf")
				var applied core.AppModuleInput
				if err := moduleRead(filepath.Join(s.moduleDir("load-balance"), "balancers", id+".json"), &applied); err != nil {
					t.Fatal(err)
				}
				token := loadBalanceReadyToken(applied)
				balancerServer = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != loadBalanceReadyPath {
						t.Errorf("probe contacted upstream route %s", r.URL.Path)
					}
					w.Header().Set("X-Panel-LB-Ready", token)
					w.WriteHeader(204)
				})}
				go balancerServer.Serve(listener)
			}
			return "", nil
		}
		if binary != s.Config.NginxBin || strings.Join(args, " ") != "-t -c "+s.Config.NginxConf {
			t.Fatalf("validated a different Nginx or main config: %s %v", binary, args)
		}
		checks++
		if fail {
			return "selected version rejected candidate", errors.New("syntax failure")
		}
		return "selected version syntax OK", nil
	})
	s.Config.NginxBin = filepath.Join(t.TempDir(), "selected-nginx")
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	s.Config.SecurityDir = filepath.Join(t.TempDir(), "security")
	// Linux pathname sockets are limited to 107 bytes, including test paths.
	root, err := os.MkdirTemp("", "panel-writer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	s.Config.SystemRoot = root
	s.Config.NginxConf = s.systemPath("/etc/nginx/nginx.conf")
	s.Config.SecurityDir = s.systemPath("/etc/panel/security-apps")
	s.Config.ConfDir = s.systemPath("/etc/nginx/sites-enabled")
	s.Config.StateDir = s.systemPath("/var/lib/panel-executor/sites")
	for _, dir := range []string{filepath.Dir(s.Config.NginxConf), s.Config.SecurityDir, s.Config.ConfDir, s.Config.StateDir} {
		if err := os.MkdirAll(dir, 0750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(s.systemPath("/proc/1234"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.Config.NginxBin, s.systemPath("/proc/1234/exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.systemPath("/etc/panel"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {\n  log_format panel_site escape=json '{\"time\":\"$time_iso8601\"}';\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return s, &checks
}

func TestLoadBalanceAppliedRequiresMatchingResponseAndClosedRemovedPort(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		marker bool
		ok     bool
	}{{"wrong-marker", 204, false, false}, {"wrong-status", 200, true, false}, {"matching", 204, true, true}} {
		t.Run(c.name, func(t *testing.T) {
			domain := "readiness.localhost"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead || r.URL.Path != loadBalanceReadyPath || r.Host != domain {
					t.Error("unexpected local probe", r.Method, r.URL.Path, r.Host)
				}
				marker := "wrong"
				if c.marker {
					_, localPort, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String())
					n, _ := strconv.Atoi(localPort)
					marker = loadBalanceReadyToken(core.AppModuleInput{Domain: domain, Port: n})
				}
				w.Header().Set("X-Panel-LB-Ready", marker)
				w.WriteHeader(c.status)
			}))
			defer server.Close()
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			n, _ := strconv.Atoi(port)
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			err := waitLoadBalanceApplied(ctx, core.AppModuleInput{Domain: domain, Port: n}, false)
			if (err == nil) != c.ok {
				t.Fatal(c.name, err)
			}
		})
	}
	t.Run("remove-waits-for-listener", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		defer server.Close()
		_, port, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
		n, _ := strconv.Atoi(port)
		in := core.AppModuleInput{Domain: "remove.localhost", Port: n}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := waitLoadBalanceApplied(ctx, in, true); err == nil {
			t.Fatal("removal accepted a listening port")
		}
		server.Close()
		if err := waitLoadBalanceApplied(context.Background(), in, true); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadBalanceReadyTokenDistinguishesAppliedConfiguration(t *testing.T) {
	base := core.AppModuleInput{Domain: "configured.localhost", Port: 22458, Nodes: []core.AppUpstream{{Address: "127.0.0.1:22456", Weight: 1}, {Address: "127.0.0.1:22457", Weight: 1}}}
	original := loadBalanceReadyToken(base)
	for _, change := range []func(*core.AppModuleInput){func(v *core.AppModuleInput) { v.Domain = "other.localhost" }, func(v *core.AppModuleInput) { v.Port++ }, func(v *core.AppModuleInput) { v.Sticky = true }, func(v *core.AppModuleInput) { v.Nodes[0].Weight++ }, func(v *core.AppModuleInput) { v.Nodes[0].Address = "127.0.0.1:22459" }, func(v *core.AppModuleInput) { v.Nodes[0].Backup = true }} {
		v := base
		v.Nodes = append([]core.AppUpstream(nil), base.Nodes...)
		change(&v)
		if loadBalanceReadyToken(v) == original {
			t.Fatal("changed configuration accepted previous readiness response")
		}
	}
	if loadBalanceReadyToken(base) != original {
		t.Fatal("same configuration not stable")
	}
}

func loadBalanceTestInput(t *testing.T) core.AppModuleInput {
	t.Helper()
	for port := 48000; port < 48100; port++ {
		l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		l.Close()
		return core.AppModuleInput{Domain: "writer.localhost", Port: port, Nodes: []core.AppUpstream{{Address: "127.0.0.1:22346", Weight: 1}, {Address: "127.0.0.1:22347", Weight: 1}}}
	}
	t.Fatal("no local test port")
	return core.AppModuleInput{}
}

func TestSharedWebConfigurationUsesConfiguredNginxAndMainFile(t *testing.T) {
	ctx := context.Background()
	add := func(string) {}
	t.Run("waf-lifecycle-and-status", func(t *testing.T) {
		s, n := sharedNginxWriterFixture(t, false)
		if err := s.applyWAF(ctx, nil, true, add); err != nil {
			t.Fatal(err)
		}
		if err := s.applyWAF(ctx, map[string]any{"profile": "strict"}, false, add); err != nil {
			t.Fatal(err)
		}
		if v := s.softwareStatus(ctx, "nginx-waf"); !v.Installed || !v.Healthy {
			t.Fatal(v)
		}
		if err := s.uninstallWAF(ctx, add); err != nil {
			t.Fatal(err)
		}
		if *n != 4 {
			t.Fatal("missing lifecycle or status validation", *n)
		}
	})
	t.Run("load-balance-save-remove", func(t *testing.T) {
		s, n := sharedNginxWriterFixture(t, false)
		in := loadBalanceTestInput(t)
		if _, err := s.moduleLoadBalance(ctx, "save", in); err != nil {
			t.Fatal(err)
		}
		in.ExpectedRevision = 1
		if _, err := s.moduleLoadBalance(ctx, "remove", in); err != nil {
			t.Fatal(err)
		}
		if *n != 2 {
			t.Fatal(*n)
		}
	})
	t.Run("analytics", func(t *testing.T) {
		s, n := sharedNginxWriterFixture(t, false)
		if err := s.enableAnalyticsLogs(ctx); err != nil {
			t.Fatal(err)
		}
		if *n != 1 {
			t.Fatal(*n)
		}
		// Idempotent installation still verifies the running configuration and
		// does not add duplicate maps or signal another reload.
		before, _ := os.ReadFile(s.Config.NginxConf)
		if err := s.enableAnalyticsLogs(ctx); err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(s.Config.NginxConf)
		if *n != 1 || string(before) != string(after) {
			t.Fatal("idempotent installation changed configuration")
		}
	})
	t.Run("panel-access", func(t *testing.T) {
		s, n := sharedNginxWriterFixture(t, false)
		if _, err := s.applyPanelAccess(ctx, core.PanelAccess{Domain: "panel.localhost", Port: 19443}); err != nil {
			t.Fatal(err)
		}
		if *n != 1 {
			t.Fatal(*n)
		}
	})
}

func TestSharedWebSelectedNginxSyntaxFailureRestoresCandidateFiles(t *testing.T) {
	for _, writer := range []string{"waf", "load-balance", "analytics", "panel-access"} {
		t.Run(writer, func(t *testing.T) {
			s, n := sharedNginxWriterFixture(t, true)
			ctx := context.Background()
			before, _ := os.ReadFile(s.Config.NginxConf)
			var err error
			switch writer {
			case "waf":
				err = s.applyWAF(ctx, nil, true, func(string) {})
				for _, path := range []string{s.systemPath("/etc/panel/waf/http.d/10-panel-waf.conf"), s.systemPath("/etc/panel/waf/server.d/10-panel-waf.conf"), s.softwareManifestPath("nginx-waf")} {
					if _, e := os.Stat(path); !os.IsNotExist(e) {
						t.Fatal("failed WAF published candidate", path, e)
					}
				}
			case "load-balance":
				in := loadBalanceTestInput(t)
				_, err = s.moduleLoadBalance(ctx, "save", in)
				for _, path := range []string{filepath.Join(s.Config.ConfDir, "load-balance-"+core.Hash(in.Domain)[:20]+".conf"), filepath.Join(s.moduleDir("load-balance"), "balancers", core.Hash(in.Domain)[:20]+".json")} {
					if _, e := os.Stat(path); !os.IsNotExist(e) {
						t.Fatal("failed balancer published candidate", path, e)
					}
				}
			case "analytics":
				err = s.enableAnalyticsLogs(ctx)
			case "panel-access":
				path := s.systemPath(panelAccessConfig)
				if e := os.WriteFile(path, []byte("# previous entry\n"), 0640); e != nil {
					t.Fatal(e)
				}
				_, err = s.applyPanelAccess(ctx, core.PanelAccess{Domain: "panel.localhost", Port: 19443})
				b, e := os.ReadFile(path)
				if e != nil || string(b) != "# previous entry\n" {
					t.Fatal("previous entry lost", e, string(b))
				}
			}
			if err == nil || *n == 0 {
				t.Fatal("selected syntax failure accepted", err, *n)
			}
			after, e := os.ReadFile(s.Config.NginxConf)
			if e != nil || string(after) != string(before) {
				t.Fatal("failed candidate changed main config", e)
			}
		})
	}
}
