//go:build linux

package executor

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAnalyticsAppliedRejectsOldResponsesAndWaitsForNewConfiguration(t *testing.T) {
	dir, err := os.MkdirTemp("", "analytics-ready-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "ready.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != analyticsReadyPath {
			t.Error("probe reached a customer route")
		}
		switch phase.Load() {
		case 0:
			w.Header().Set("X-Panel-Analytics-Ready", "old")
			w.WriteHeader(204)
		case 1:
			w.Header().Set("X-Panel-Analytics-Ready", "new")
			w.WriteHeader(200)
		default:
			w.Header().Set("X-Panel-Analytics-Ready", "new")
			w.WriteHeader(204)
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	for _, value := range []int32{0, 1} {
		phase.Store(value)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		err := waitAnalyticsApplied(ctx, socket, "new")
		cancel()
		if err == nil {
			t.Fatal("old marker or wrong status reported applied")
		}
	}
	// A later worker starts answering; this is evidence-based polling, not a
	// fixed delay that reports success even if reload never takes effect.
	go func() { time.Sleep(80 * time.Millisecond); phase.Store(2) }()
	if err := waitAnalyticsApplied(context.Background(), socket, "new"); err != nil {
		t.Fatal(err)
	}
	server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := waitAnalyticsApplied(ctx, socket, "new"); err == nil {
		t.Fatal("absent Nginx listener reported applied")
	}
}

func TestAnalyticsReloadWithoutAppliedConfigurationRestoresMainFile(t *testing.T) {
	s, _ := sharedNginxWriterFixture(t, false)
	before, _ := os.ReadFile(s.Config.NginxConf)
	reloads := 0
	s.Config.Run = func(_ context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" && strings.Join(args, " ") == "reload nginx" {
			reloads++
			return "reload signal sent", nil
		}
		if binary != s.Config.NginxBin || strings.Join(args, " ") != "-t -c "+s.Config.NginxConf {
			t.Fatal("wrong selected validator", binary, args)
		}
		return "syntax OK", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := s.enableAnalyticsLogs(ctx); err == nil {
		t.Fatal("reload signal alone accepted as applied")
	}
	after, _ := os.ReadFile(s.Config.NginxConf)
	if string(before) != string(after) || reloads != 2 {
		t.Fatal("failed activation did not restore and reload previous configuration", reloads)
	}
}
