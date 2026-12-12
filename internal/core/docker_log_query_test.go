package core

import "testing"

func TestDockerLogQueryPreservesClosedRangeAndDefaults(t *testing.T) {
	for raw, want := range map[string]string{
		"":                                  "tail=200",
		"until=1768989200&since=1768989100": "since=1768989100&tail=200&until=1768989200",
		"tail=1":                            "tail=1",
	} {
		q, err := ParseDockerLogQuery(raw)
		if err != nil || q.Values().Encode() != want {
			t.Fatalf("query %q: %v %v", raw, q, err)
		}
	}
	for _, raw := range []string{
		"tail=0", "tail=201", "tail=all", "tail=2&tail=3", "since=1&until=1",
		"since=1768989200&until=1768989100", "since=-1", "until=253402300800",
		"since=1.1", "follow=1", "stdout=1", "since=1%26follow%3D1", "since=%",
	} {
		if _, err := ParseDockerLogQuery(raw); err == nil {
			t.Fatalf("unrecognized or invalid log option accepted: %q", raw)
		}
	}
}
