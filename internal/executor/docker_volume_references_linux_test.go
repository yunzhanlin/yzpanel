//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDockerVolumeReferencesIncludesStoppedAndBindsExactName(t *testing.T) {
	selected := strings.Repeat("a", 64) // anonymous volume
	stopped := strings.Repeat("a", 63) + "1"
	other := strings.Repeat("b", 64)
	queries := 0
	failVolume := false
	read := func(_ context.Context, method, endpoint string, _, out any, _ int64) ([]byte, error) {
		t.Helper()
		if method != http.MethodGet {
			t.Fatalf("reference read issued %s", method)
		}
		queries++
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		switch u.Path {
		case "/volumes/" + selected:
			driver := "local"
			if failVolume && queries == 3 {
				driver = "different"
			}
			raw, _ = json.Marshal(map[string]string{"Name": selected, "Driver": driver, "Mountpoint": "/private-host/volume"})
		case "/containers/json":
			var filter map[string][]string
			if u.Query().Get("all") != "1" || json.Unmarshal([]byte(u.Query().Get("filters")), &filter) != nil ||
				len(filter["volume"]) != 1 || filter["volume"][0] != selected {
				t.Fatal("did not query stopped and running containers for the exact volume")
			}
			mount := func(kind, name, path string, rw bool) map[string]any {
				return map[string]any{"Type": kind, "Name": name, "Destination": path, "RW": rw, "Source": "/private-host/source"}
			}
			raw, _ = json.Marshal([]any{
				map[string]any{
					"Id": stopped, "Names": []string{"/stopped-example"}, "State": "exited",
					"Labels": map[string]string{"com.docker.compose.project": "fixture_project", "other": "private"},
					"Mounts": []any{mount("volume", selected, "/cache", false), mount("volume", selected, "/data", true)},
				},
				map[string]any{
					"Id": other, "Names": []string{"/another"}, "State": "running",
					"Mounts": []any{mount("volume", other, "/"+selected, true), mount("bind", selected, "/bind", true)},
				},
			})
		default:
			t.Fatal("unknown request", endpoint)
		}
		return raw, json.Unmarshal(raw, out)
	}
	report, err := readDockerVolumeReferences(context.Background(), selected, read)
	if err != nil || report.Volume != selected || len(report.Containers) != 1 || queries != 3 {
		t.Fatalf("wrong volume references: %+v (%v)", report, err)
	}
	container := report.Containers[0]
	if container.ID != stopped || container.Name != "stopped-example" || container.State != "exited" ||
		container.Project != "fixture_project" || len(container.Mounts) != 2 || container.Mounts[0].Path != "/cache" ||
		!container.Mounts[0].ReadOnly || container.Mounts[1].Path != "/data" || container.Mounts[1].ReadOnly {
		t.Fatalf("wrong stopped-container mount projection: %+v", container)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "private") {
		t.Fatal("raw daemon paths or labels escaped the report")
	}
	failVolume, queries = true, 0
	if _, err := readDockerVolumeReferences(context.Background(), selected, read); err == nil {
		t.Fatal("read accepted a volume that changed during inspection")
	}
}
