//go:build linux

package executor

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestDockerLogTextFramesAndTTY(t *testing.T) {
	frame := func(stream byte, text string) []byte {
		header := make([]byte, 8)
		header[0] = stream
		binary.BigEndian.PutUint32(header[4:], uint32(len(text)))
		return append(header, text...)
	}
	tty := "2026-12-05T13:36:13.123Z visible line\n"
	for _, item := range []struct {
		source []byte
		want   string
		ok     bool
	}{
		{nil, "", true},
		{[]byte(tty), tty, true},
		{append(frame(1, "standard\n"), frame(2, "error\n")...), "standard\nerror\n", true},
		{append(frame(1, "good-first"), frame(2, "truncated")[:10]...), "", false},
		{frame(3, "daemon error"), "", false},
	} {
		got, err := dockerLogText(item.source)
		if got != item.want || (err == nil) != item.ok {
			t.Fatalf("log protocol yielded %q, %v", got, err)
		}
	}
}

func TestDockerContainerLogWindowNative(t *testing.T) {
	id := os.Getenv("PANEL_DOCKER_LOG_NATIVE_ID")
	if id == "" {
		t.Skip("explicit isolated Docker log fixture required")
	}
	if !core.ValidDockerContainerID(id) {
		t.Fatal("a full container ID is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	all, err := dockerLogs(ctx, id, core.DockerLogQuery{Tail: 200})
	if err != nil {
		t.Fatal(err)
	}
	var first, second time.Time
	for _, row := range strings.Split(all, "\n") {
		date, marker, ok := strings.Cut(strings.TrimSuffix(row, "\r"), " ")
		if !ok || marker != "qa-log-first" && marker != "qa-log-second" {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, date)
		if err != nil {
			t.Fatal(err)
		}
		if marker == "qa-log-first" {
			first = at
		} else {
			second = at
		}
	}
	if first.IsZero() || second.Sub(first) < 2*time.Second {
		t.Fatal("native stdout/stderr fixture markers were not both observed in order")
	}
	query := core.DockerLogQuery{Since: first.Unix() + 1, Tail: 1}
	filtered, err := dockerLogs(ctx, id, query)
	if err != nil || strings.Contains(filtered, "qa-log-first") || !strings.Contains(filtered, "qa-log-second") {
		t.Fatalf("native since/tail selection was incorrect: %v", err)
	}
	query = core.DockerLogQuery{Until: second.Unix(), Tail: 200}
	earlier, err := dockerLogs(ctx, id, query)
	if err != nil || !strings.Contains(earlier, "qa-log-first") || strings.Contains(earlier, "qa-log-second") {
		t.Fatalf("native until selection was incorrect: %v", err)
	}
	if os.Getenv("PANEL_DOCKER_LOG_NATIVE_TTY") == "" {
		req := httptest.NewRequest(http.MethodGet, "/v1/docker/containers/"+id+"/stats", nil)
		req.SetPathValue("id", id)
		response := httptest.NewRecorder()
		dockerContainerStats(response, req)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), id) {
			t.Fatalf("native Docker stats: HTTP %d", response.Code)
		}
	}
	t.Log("native Docker log timestamps, actual stdout/stderr, bounded tail and both real time-window boundaries")
}
