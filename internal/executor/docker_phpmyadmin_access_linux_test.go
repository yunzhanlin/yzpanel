//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestPhpMyAdminAccessRequiresLoopbackAndTrustedBinding(t *testing.T) {
	id, serverID := core.ID(), core.ID()
	project := composeMetadata{ID: id, Engine: "panel_" + id[:12], TemplateID: core.PhpMyAdmin523PHP8337Template, Services: 1, HostPort: 18861}
	spec, err := core.PhpMyAdminCompose(project.TemplateID, project.HostPort, "", "")
	if err != nil {
		t.Fatal(err)
	}
	image := ""
	for _, line := range strings.Split(spec, "\n") {
		if ref, ok := strings.CutPrefix(strings.TrimSpace(line), "image: "); ok {
			image = ref
		}
	}
	if image == "" {
		t.Fatal("expected pinned Compose image")
	}
	raw := map[string]any{
		"Id": strings.Repeat("b", 64),
		"Config": map[string]any{"Image": image, "Env": []string{"PMA_ARBITRARY=1"}, "Labels": map[string]string{
			"com.docker.compose.project": project.Engine, "com.docker.compose.service": "phpmyadmin", "com.docker.compose.oneoff": "False",
		}},
		"State": map[string]any{"Status": "running", "Pid": 123, "StartedAt": "2026-12-05T08:00:00Z"},
		"NetworkSettings": map[string]any{"Ports": map[string][]map[string]string{
			"80/tcp": {{"HostIp": "127.0.0.1", "HostPort": "18861"}},
		}},
	}
	wire, _ := json.Marshal(raw)
	var state phpMyAdminInspection
	if err := json.Unmarshal(wire, &state); err != nil {
		t.Fatal(err)
	}
	if mode, ok := phpMyAdminAccessMode(state, project); !ok || mode != "chosen_at_login" {
		t.Fatal("fixed phpMyAdmin setup was not accepted")
	}
	original := state.Network.Ports["80/tcp"][0]
	state.Network.Ports["80/tcp"][0].HostIP = "0.0.0.0"
	if _, ok := phpMyAdminAccessMode(state, project); ok {
		t.Fatal("public binding accepted")
	}
	state.Network.Ports["80/tcp"][0] = original
	state.Network.Ports["8080/tcp"] = []composeUpdatePort{original}
	if _, ok := phpMyAdminAccessMode(state, project); ok {
		t.Fatal("unexpected secondary port accepted")
	}
	delete(state.Network.Ports, "8080/tcp")
	state.Config.Image = "phpmyadmin:latest"
	if _, ok := phpMyAdminAccessMode(state, project); ok {
		t.Fatal("unverified image accepted")
	}
	state.Config.Image = image
	project.MySQLServerID = serverID
	state.Config.Env = []string{"PMA_HOST=localhost", "PMA_SOCKET=" + core.PhpMyAdminSocketTarget + "/mysql.sock"}
	raw["Mounts"] = []map[string]any{{"Type": "bind", "Source": core.PhpMyAdminSocketDirectory(id, serverID), "Destination": core.PhpMyAdminSocketTarget, "RW": false}}
	raw["Config"].(map[string]any)["Env"] = state.Config.Env
	wire, _ = json.Marshal(raw)
	if err := json.Unmarshal(wire, &state); err != nil {
		t.Fatal(err)
	}
	if mode, ok := phpMyAdminAccessMode(state, project); !ok || mode != "local_socket" {
		t.Fatal("read-only socket or active binding was rejected")
	}
	state.Mounts[0].ReadWrite = true
	if _, ok := phpMyAdminAccessMode(state, project); ok {
		t.Fatal("writable database socket directory accepted")
	}
}

func TestPhpMyAdminAccessRealRunningProject(t *testing.T) {
	id := os.Getenv("PANEL_QA_PHPMYADMIN_ACCESS_PROJECT")
	if id == "" || os.Geteuid() != 0 {
		t.Skip("requires an explicitly selected signed Compose fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	report, err := readPhpMyAdminAccess(ctx, id)
	if err != nil || report.ProjectID != id || report.DatabaseMode != "chosen_at_login" ||
		report.Listener.HTTPStatus != http.StatusOK || !core.MatchesPanelPhpMyAdminImage(report.TemplateID, report.Image) {
		t.Fatalf("running phpMyAdmin access failed: status=%d error=%v", report.Listener.HTTPStatus, err)
	}
	if report.PHP == nil || !core.ValidPhpMyAdminRuntime(*report.PHP) {
		t.Fatal("running phpMyAdmin PHP could not be verified")
	}
	t.Logf("verified pinned phpMyAdmin image, live HTTP %d, exact loopback bind and PHP %s (%d extensions)",
		report.Listener.HTTPStatus, report.PHP.Version, len(report.PHP.Extensions))
}

func TestMySQLGreetingRequiresExactVersionAndInitialPacket(t *testing.T) {
	payload := append([]byte{10}, []byte("8.4.13\x00")...)
	payload = append(payload, make([]byte, 30)...)
	valid := append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
	if !mysqlGreetingMatches(bytes.NewReader(valid), "8.4.13") {
		t.Fatal("exact MySQL greeting refused")
	}
	cases := [][]byte{
		nil, valid[:len(valid)-1], append([]byte{0xff, 0xff, 0, 0}, payload...), append([]byte{byte(len(payload)), 0, 0, 1}, payload...),
	}
	for _, bad := range cases {
		if mysqlGreetingMatches(bytes.NewReader(bad), "8.4.13") {
			t.Fatal("incomplete or non-initial response accepted")
		}
	}
	if mysqlGreetingMatches(bytes.NewReader(valid), "8.4.12") {
		t.Fatal("response from another version accepted")
	}
}

func TestPhpMyAdminPHPInventoryRejectsUnverifiedOutput(t *testing.T) {
	valid := decodePhpMyAdminPHP([]byte(`{"version":"8.3.37","extensions":["mysqli","Zend OPcache","Core"]}`))
	if valid == nil || len(valid.Extensions) != 3 || valid.Extensions[0] != "Core" {
		t.Fatalf("valid runtime could not be decoded: %+v", valid)
	}
	for _, raw := range []string{
		`null`,
		`{"version":"8.3","extensions":["Core"]}`,
		`{"version":"8.3.37","version":"8.3.37","extensions":["Core"]}`,
		`{"version":"8.3.37","extensions":["Core","Core"]}`,
		`{"version":"8.3.37","extensions":["Core"],"environment":"private"}`,
		`{"version":"8.3.37","extensions":["Core"]} {}`,
	} {
		if result := decodePhpMyAdminPHP([]byte(raw)); result != nil {
			t.Errorf("accepted invalid inventory %q: %+v", raw, result)
		}
	}
}
