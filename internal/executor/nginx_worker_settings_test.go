package executor

import (
	"bytes"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestNginxWorkerTuningChangesOnlyExactScopes(t *testing.T) {
	source := []byte("# worker_processes 8;\nevents { worker_connections 1024; }\nworker_processes auto;\nhttp { log_format fixture 'worker_connections 999; }'; }\n")
	before, err := nginxWorkerSettingsFromConfig(source)
	if err != nil {
		t.Fatal(err)
	}
	got, err := before.render(source, core.NginxWorkerSettings{Processes: "3", Connections: 512})
	want := bytes.Replace(bytes.Replace(source, []byte("worker_connections 1024"), []byte("worker_connections 512"), 1), []byte("worker_processes auto"), []byte("worker_processes 3"), 1)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("did not preserve exact non-tuning configuration", string(got), err)
	}
	for _, invalid := range []string{
		"worker_processes 1; worker_processes 2; events { worker_connections 256; }",
		"worker_processes 1; http { worker_connections 256; }",
		"worker_processes 1; events { worker_connections 256; } events { }",
		strings.Replace(string(source), "worker_processes auto;", `worker_processes "auto";`, 1),
		strings.Replace(string(source), "1024", "1024; invalid {", 1),
	} {
		if _, err := nginxWorkerSettingsFromConfig([]byte(invalid)); err == nil {
			t.Fatal("unsafe or ambiguous configuration accepted", invalid)
		}
	}
}

func TestNginxHTTPTuningScopesAndRestoration(t *testing.T) {
	original := []byte("worker_processes auto;\nevents { worker_connections 1024; }\nhttp {\n # gzip off;\n gzip off;\n server { gzip off; client_max_body_size 1m; }\n}\n")
	old, err := nginxWorkerSettingsFromConfig(original)
	if err != nil || old.HTTP.Gzip != "off" || old.HTTP.BodyLimit != "" {
		t.Fatal(err)
	}
	next := old.NginxWorkerSettings
	next.HTTP = core.NginxHTTPSettings{Gzip: "on", GzipLevel: "5", GzipMin: "1k", BodyLimit: "64m", Bucket: "512", HeaderBuffer: "2k", BodyBuffer: "16k", Keepalive: "45"}
	data, err := old.render(original, next)
	if err != nil || !bytes.Contains(data, []byte("server { gzip off; client_max_body_size 1m; }")) {
		t.Fatal(err)
	}
	changed, err := nginxWorkerSettingsFromConfig(data)
	if err != nil || changed.NginxWorkerSettings != next {
		t.Fatal(err)
	}
	restored, err := changed.render(data, old.NginxWorkerSettings)
	if err != nil || !bytes.Equal(restored, original) {
		t.Fatal("original bytes not restored", err)
	}
	for _, bad := range []string{"off; extra", " yes", "0", "ON", "on\n"} {
		next.HTTP.Gzip = bad
		if _, e := old.render(original, next); e == nil {
			t.Fatal("unsafe value accepted")
		}
	}
	for _, other := range []string{"gzip on; gzip off;", "gzip 'on';", "gzip other;"} {
		custom := bytes.Replace(original, []byte("\n gzip off;"), []byte("\n "+other), 1)
		settings, err := nginxWorkerSettingsFromConfig(custom)
		if err != nil {
			t.Fatal(err)
		}
		input := settings.NginxWorkerSettings
		input.HTTP.Gzip = "off"
		if _, err = settings.render(custom, input); err == nil {
			t.Fatal("changed unsupported directive", other)
		}
	}
}
