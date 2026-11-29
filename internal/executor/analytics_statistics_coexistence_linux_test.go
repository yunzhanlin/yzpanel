//go:build linux

package executor

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyticsLoggingReusesVerifiedStatisticsRequestIDsWithoutMutation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native Root-owned Unix probe fixture required")
	}
	for _, healthy := range []bool{true, false} {
		t.Run(map[bool]string{true: "loaded-original", false: "wrong-loaded-identity"}[healthy], func(t *testing.T) {
			svc, _ := sharedNginxWriterFixture(t, false)
			svc.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("read-only reuse issued a command")
				return "", nil
			}
			socket := svc.statisticsHealthSocket()
			if err := os.MkdirAll(filepath.Dir(socket), 0750); err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			nonce := strings.Repeat("a", 32)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/" {
					t.Error("probe escaped its private read-only path")
				}
				actual := nonce
				if !healthy {
					actual = strings.Repeat("b", 32)
				}
				_, _ = w.Write([]byte("yunzhan-statistics-log-v2:" + actual))
			})}
			go server.Serve(listener)
			t.Cleanup(func() { server.Close() })
			source := []byte("events {}\nhttp {\n  " + statisticsNginxPathMap + "\n  " + statisticsNginxRefererMap + "\n  log_format panel_site escape=json '" + statisticsNginxRequestFormat + "';\n}\n")
			candidate, err := statisticsNginxHealthConfig(source, socket, nonce)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(svc.Config.NginxConf, candidate, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(svc.Config.NginxConf)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			err = svc.enableAnalyticsLogs(ctx)
			if healthy && err != nil || !healthy && err == nil {
				t.Fatal("loaded identity was not required", err)
			}
			after, statErr := os.Stat(svc.Config.NginxConf)
			raw, readErr := os.ReadFile(svc.Config.NginxConf)
			if statErr != nil || readErr != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || string(raw) != string(candidate) {
				t.Fatal("existing statistics source, inode or request-ID format changed", statErr, readErr)
			}
			if strings.Contains(string(raw), "# panel analytics readiness begin") {
				t.Fatal("another readiness block was added to an already owned statistics configuration")
			}
		})
	}
}
