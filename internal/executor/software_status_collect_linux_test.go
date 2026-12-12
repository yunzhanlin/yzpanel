//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestSoftwareStatusReturnsVerifiedRowsBesideBlockedNativeCheck(t *testing.T) {
	ids := []string{"nginx-waf", "disk-analysis", "platform-ops", "load-balance"}
	slots := make(chan struct{}, 2)
	var active, peak atomic.Int32
	release := make(chan struct{})
	defer close(release)
	probe := func(ctx context.Context, id string) core.SoftwareAppStatus {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		if id == "nginx-waf" {
			<-release // The total deadline remains enforced even if this probe stalls.
		}
		if id == "load-balance" {
			<-ctx.Done()
		}
		return core.SoftwareAppStatus{ID: id, Installed: true, Healthy: true, Version: "1.4.1"}
	}
	start := time.Now()
	result := collectSoftwareStatus(context.Background(), ids, 450*time.Millisecond, func(string) time.Duration { return 200 * time.Millisecond }, slots, probe)
	if time.Since(start) > 2*time.Second || len(result) != len(ids) || peak.Load() > 2 {
		t.Fatalf("unbounded or incomplete collection: %v", result)
	}
	for i, row := range result {
		if row.ID != ids[i] {
			t.Fatalf("unstable order: %v", result)
		}
		if i == 0 || i == 3 {
			if !row.StateUnknown || row.Installed || row.Healthy {
				t.Fatalf("timeout was interpreted as verified: %v", row)
			}
		} else if row.StateUnknown || !row.Installed || !row.Healthy || row.Version != "1.4.1" {
			t.Fatalf("verified software lost: %v", row)
		}
	}
}

func TestSoftwareStatusRejectsDifferentIDAndPreservesAuthoritativeNotInstalled(t *testing.T) {
	result := collectSoftwareStatus(context.Background(), []string{"disk-analysis", "platform-ops"}, time.Second, func(string) time.Duration { return time.Second },
		make(chan struct{}, 2), func(_ context.Context, id string) core.SoftwareAppStatus {
			if id == "disk-analysis" {
				return core.SoftwareAppStatus{ID: "unexpected", Installed: true}
			}
			return core.SoftwareAppStatus{ID: id, Detail: "未安装"}
		})
	if !result[0].StateUnknown || result[0].Installed || result[1].StateUnknown || result[1].Installed {
		t.Fatal(result)
	}
}

func TestSoftwareStatusObservesLongerLoadBalancerWithinSharedDeadline(t *testing.T) {
	ids := []string{"pm2-manager", "disk-analysis", "load-balance"}
	start := []string{}
	result := collectSoftwareStatus(context.Background(), ids, time.Second, func(id string) time.Duration {
		if id == "load-balance" {
			return 500 * time.Millisecond
		}
		return 40 * time.Millisecond
	}, make(chan struct{}, 1), func(ctx context.Context, id string) core.SoftwareAppStatus {
		start = append(start, id)
		if id != "disk-analysis" {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		return core.SoftwareAppStatus{ID: id, Installed: true, Version: "1.9.0"}
	})
	if len(start) != 3 || start[0] != "load-balance" || !result[0].StateUnknown || result[0].Installed ||
		result[1].ID != "disk-analysis" || !result[1].Installed || result[2].StateUnknown || !result[2].Installed {
		t.Fatalf("expected bounded load-balancer observation and preserved catalogue order: started=%v status=%v", start, result)
	}
}

func TestLoadBalanceInventoryDoesNotWaitForGlobalWebMutex(t *testing.T) {
	root := t.TempDir()
	s := &Service{Config: Config{SystemRoot: root, SecurityDir: filepath.Join(root, "security-apps")}}
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, core.LoadBalanceInventoryPath, nil).WithContext(ctx))
	var row core.SoftwareAppStatus
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &row) != nil ||
		row.ID != "load-balance" || row.StateUnknown || row.Installed || ctx.Err() != nil {
		t.Fatalf("independent legacy inventory failed: HTTP %d: %s", w.Code, w.Body.String())
	}
}
