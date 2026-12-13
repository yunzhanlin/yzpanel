package executor

import (
	"bytes"
	"testing"
)

func TestNginxPrivateStatusRoundTrip(t *testing.T) {
	orig := []byte("worker_processes auto;\nevents { worker_connections 1024; }\nhttp {\n    # unchanged\n}\n")
	s, err := nginxWorkerSettingsFromConfig(orig)
	if err != nil {
		t.Fatal(err)
	}
	next := s.NginxWorkerSettings
	next.StatusSocket = true
	*next.HTTP.Fields()["gzip"] = "on"
	data, err := s.render(orig, next)
	if err != nil || bytes.Count(data, []byte(nginxStatusSocket)) != 1 {
		t.Fatalf("enable: %v", err)
	}
	on, err := nginxWorkerSettingsFromConfig(data)
	if err != nil || !on.StatusSocket {
		t.Fatal("missing status listener")
	}
	restored, err := on.render(data, s.NginxWorkerSettings)
	if err != nil || !bytes.Equal(restored, orig) {
		t.Fatalf("restore: %q %v", restored, err)
	}
	foreign := bytes.Replace(data, []byte("server_name localhost;"), []byte("server_name custom;"), 1)
	custom, err := nginxWorkerSettingsFromConfig(foreign)
	if err != nil || custom.StatusSocket {
		t.Fatal("claimed unmanaged listener")
	}
	if _, err = custom.render(foreign, next); err == nil {
		t.Fatal("duplicate listener allowed")
	}
}
