//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestElasticsearchIndexOverviewReadsConcreteIndexes(t *testing.T) {
	id := strings.Repeat("a", 32)
	call := func(_ context.Context, method, path string, in, out any) (int, error) {
		u, err := url.Parse(path)
		if err != nil || u.Path != "/_resolve/index/events-*" || method != http.MethodGet || in != nil ||
			u.Query().Get("expand_wildcards") != "open,closed" {
			t.Fatalf("unexpected request %s %s", method, path)
		}
		return http.StatusOK, json.Unmarshal([]byte(`{"indices":[
			{"name":"events-winter","attributes":["closed"]},
			{"name":"events-spring","attributes":["open"]},
			{"name":".protected","attributes":["open","system"]},
			{"name":"events-internal","attributes":["open","hidden"]},
			{"name":"events-stream-back","attributes":["open"],"data_stream":"events"}
		]}`), out)
	}
	out, err := readElasticsearchIndexOverview(t.Context(), call, id, "events-")
	want := []core.ElasticsearchIndexRow{{Name: "events-spring", State: "open"}, {Name: "events-winter", State: "closed"}}
	if err != nil || !out.ValidForProject(id, "events-") || !reflect.DeepEqual(out.Indices, want) || out.Truncated {
		t.Fatalf("got %+v, error %v", out, err)
	}
}

func TestElasticsearchIndexOverviewDoesNotTreatFailureAsEmpty(t *testing.T) {
	for _, test := range []struct {
		label string
		code  int
		body  string
		ok    bool
	}{
		{"empty", http.StatusOK, `{}`, true},
		{"missing API", http.StatusNotFound, `{}`, false},
		{"unrecognized state", http.StatusOK, `{"indices":[{"name":"events","attributes":[]}]}`, false},
		{"other prefix", http.StatusOK, `{"indices":[{"name":"logs","attributes":["open"]}]}`, false},
		{"duplicate index", http.StatusOK, `{"indices":[{"name":"events","attributes":["open"]},{"name":"events","attributes":["closed"]}]}`, false},
	} {
		t.Run(test.label, func(t *testing.T) {
			call := func(_ context.Context, _, _ string, _, out any) (int, error) {
				return test.code, json.Unmarshal([]byte(test.body), out)
			}
			out, err := readElasticsearchIndexOverview(t.Context(), call, strings.Repeat("a", 32), "events")
			if (err == nil) != test.ok || err == nil && (out.Indices == nil || len(out.Indices) != 0) {
				t.Fatalf("got %+v, error %v", out, err)
			}
		})
	}
}
