package core

import (
	"context"
	"io"
	"local/panel/internal/nginxcontrol"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestExecutorClientReservesNginxCompensationWindowOnlyForFixedSwitch(t *testing.T) {
	client := NewExecutorClient("unused-test-socket")
	var remaining time.Duration
	client.Client.Transport = scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()
		if !ok {
			t.Fatal("missing bounded transport")
		}
		remaining = time.Until(deadline)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
	})
	for _, item := range []struct {
		method, path string
		long         bool
	}{
		{"POST", "/v1/nginx/switch", true},
		{"GET", "/v1/nginx/switch", false},
		{"POST", "/v1/nginx/switch/extra", false},
		{"GET", "/v1/runtimes/nginx/inspection", false},
		{"POST", "/v1/software/nginx-waf/configure", false},
		{"POST", "/v1/software/nginx-waf/update", true},
		{"GET", "/v1/software/nginx-waf/update", false},
		{"POST", "/v1/software/nginx-waf/update/extra", false},
		{"POST", "/v1/software/apache-waf/update", false},
	} {
		var out map[string]any
		if err := client.Call(context.Background(), item.method, item.path, nil, &out); err != nil {
			t.Fatal(err)
		}
		want := 90 * time.Second
		if item.long {
			want = nginxcontrol.Call
		}
		if remaining < want-time.Second || remaining > want || client.Client.Timeout != 90*time.Second {
			t.Fatal("native switch profile leaked to another call or lost compensation", item, remaining, client.Client.Timeout)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var out map[string]any
	if err := client.Call(ctx, "POST", "/v1/nginx/switch", nil, &out); err != nil || remaining > 100*time.Millisecond {
		t.Fatal("switch ignored an earlier caller deadline", err, remaining)
	}
}
