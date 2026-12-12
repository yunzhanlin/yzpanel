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
