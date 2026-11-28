//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestIntrusionMigrationHTTPReleaseGateBeforeHostWork(t *testing.T) {
	s, _, calls := intrusionRuntimeFixture(t)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	for _, tc := range []struct {
		version  string
		settings map[string]any
		want     int
	}{
		{intrusionTransactionVersion, nil, 409},
		{"", nil, 409},
		{"1.1", nil, 409},
		{intrusionTransactionVersion, map[string]any{"max_retry": 5}, 400},
	} {
		body, _ := json.Marshal(map[string]any{"job_id": core.ID(), "version": tc.version, "settings": tc.settings})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/software/intrusion-prevention/migrate", strings.NewReader(string(body))))
		if w.Code != tc.want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if *calls != 0 || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("gated request touched host", *calls)
	}
	if err := s.migrateIntrusionBackend(context.Background(), func(string) { t.Fatal("missing identity logged progress") }); err == nil || *calls != 0 {
		t.Fatal("missing original identity reached host", err)
	}
}
