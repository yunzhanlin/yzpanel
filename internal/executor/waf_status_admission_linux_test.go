//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The software list and workspace are real HTTP handlers over private files.
// Only native execution is a controlled adapter; no live CRS parser is burst.
func TestWAFStatusHTTPDoesNotOverlapNativeParsers(t *testing.T) {
	for _, pair := range [][2]string{{"/v1/software", "/v1/software"}, {"/v1/software", "/v1/software/nginx-waf/config"}, {"/v1/software/nginx-waf/config", "/v1/software"}, {"/v1/software/nginx-waf/config", "/v1/software/nginx-waf/config"}} {
		t.Run(strings.TrimPrefix(pair[0], "/v1/")+"-then-"+strings.TrimPrefix(pair[1], "/v1/"), func(t *testing.T) {
			s, _ := wafLegacyVersionFixture(t, "2.5.2")
			var active, maximum, calls atomic.Int32
			entered := make(chan struct{}, 2)
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			s.Config.RunWait = func(ctx context.Context, _ time.Duration, _ string, _ ...string) (string, error) {
				n := active.Add(1)
				defer active.Add(-1)
				for old := maximum.Load(); old < n && !maximum.CompareAndSwap(old, n); old = maximum.Load() {
				}
				calls.Add(1)
				entered <- struct{}{}
				select {
				case <-release:
					return "private native configuration accepted", nil
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
			mux := http.NewServeMux()
			s.softwareRoutes(mux)
			start := func(path string) <-chan *httptest.ResponseRecorder {
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer cancel()
					w := httptest.NewRecorder()
					mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil).WithContext(ctx))
					done <- w
				}()
				return done
			}
			first := start(pair[0])
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("first real handler never entered validation")
			}
			second := start(pair[1])
			overlap := false
			select {
			case <-entered:
				overlap = true
			case <-time.After(100 * time.Millisecond):
			}
			unblock()
			for i, done := range []<-chan *httptest.ResponseRecorder{first, second} {
				select {
				case w := <-done:
					if w.Code != 200 {
						t.Fatal("status request failed", w.Code, w.Body.String())
					}
					var status core.SoftwareAppStatus
					if pair[i] == "/v1/software" {
						var list []core.SoftwareAppStatus
						if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
							t.Fatal(err)
						}
						for _, item := range list {
							if item.ID == "nginx-waf" {
								status = item
							}
						}
					} else {
						var out struct {
							Status core.SoftwareAppStatus `json:"status"`
						}
						if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
							t.Fatal(err)
						}
						status = out.Status
					}
					if !status.Installed || !status.Healthy || status.Version != "2.5.2" {
						t.Fatal("queued inspection lost original health/version", status)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("real status handler did not finish")
				}
			}
			if overlap || maximum.Load() != 1 || calls.Load() != 2 {
				t.Fatalf("concurrent full native parsers: overlap=%v max=%d calls=%d", overlap, maximum.Load(), calls.Load())
			}
		})
	}
}

func TestWAFStatusHTTPCancelledLockWaitDoesNotInspectLater(t *testing.T) {
	for _, path := range []string{"/v1/software", "/v1/software/nginx-waf/config"} {
		t.Run(path, func(t *testing.T) {
			s, _ := wafLegacyVersionFixture(t, "2.5.2")
			var calls atomic.Int32
			s.Config.RunWait = func(context.Context, time.Duration, string, ...string) (string, error) { calls.Add(1); return "", nil }
			mux := http.NewServeMux()
			s.softwareRoutes(mux)
			s.mu.Lock()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil).WithContext(ctx))
				done <- w
			}()
			var response *httptest.ResponseRecorder
			select {
			case response = <-done:
			case <-time.After(100 * time.Millisecond):
			}
			s.mu.Unlock()
			if response == nil {
				select {
				case response = <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("late request stuck")
				}
			}
			if response.Code != 503 || calls.Load() != 0 {
				t.Fatal("cancelled read entered native validation", response.Code, calls.Load())
			}
			if !s.mu.TryLock() {
				t.Fatal("cancelled inspection leaked shared lock")
			}
			s.mu.Unlock()
		})
	}
}

func TestWAFStatusKeepsConcreteNativeFailure(t *testing.T) {
	s, _ := wafLegacyVersionFixture(t, "2.5.2")
	s.Config.RunWait = func(context.Context, time.Duration, string, ...string) (string, error) {
		return "", errors.New("QA selected native syntax rejected")
	}
	status := s.softwareStatus(context.Background(), "nginx-waf")
	if status.Healthy || !status.Installed || !strings.Contains(status.Detail, "Nginx 配置校验") || !strings.Contains(status.Detail, "QA selected native syntax rejected") {
		t.Fatal("native failure was flattened into generic installed state", status)
	}
}
