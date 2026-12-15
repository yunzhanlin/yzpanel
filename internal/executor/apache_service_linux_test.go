package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"testing"
	"time"
)

func TestApacheServiceStateMachine(t *testing.T) {
	for _, v := range []struct {
		state, action string
		allowed       bool
	}{
		{"active", "start", false}, {"inactive", "start", true}, {"failed", "reload", false}, {"active", "reload", true}, {"active", "restart", true}, {"active", "stop", true}, {"inactive", "stop", false}, {"activating", "check", false}, {"active", "enable", false},
	} {
		if apacheServiceAllowed(v.state, v.action) != v.allowed {
			t.Fatal(v)
		}
	}
}

func TestApacheServiceIsolatedLifecycle(t *testing.T) {
	if os.Getenv("YZ_APACHE_LIFECYCLE") != "1" {
		t.Skip("isolated test instance only")
	}
	host, e := os.Hostname()
	if e != nil || host != "lima-qy1046" {
		t.Fatal("not the isolated test instance")
	}
	s := New(Config{StateDir: "/var/lib/panel-executor", SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", NginxBin: "/usr/sbin/nginx"})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	before, e := s.apacheServiceSnapshot(ctx)
	if e != nil || before.State != "active" {
		t.Fatal(e, before.State)
	}
	defer func() {
		if state, _, _ := s.apacheRunningRelease(context.Background()); state != "active" {
			if _, e := s.Config.Run(context.Background(), "/usr/bin/systemctl", "start", "panel-apache"); e != nil {
				t.Error(e)
			}
		}
	}()
	for _, action := range []string{"check", "reload", "restart", "stop", "start"} {
		result, e := s.changeApacheService(ctx, core.ApacheServiceRequest{Action: action, Revision: before.Revision})
		if e != nil {
			t.Fatal(action, e)
		}
		if action == "stop" {
			if _, e = s.changeApacheService(ctx, core.ApacheServiceRequest{Action: "start", Revision: before.Revision}); e == nil {
				t.Fatal("stale state accepted")
			}
		}
		t.Log(action, result.State, result.PID)
		before = result
	}
}
