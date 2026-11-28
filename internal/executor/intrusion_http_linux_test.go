//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestIntrusionHTTPRecoveryLostReplyObservesSameOriginalWithoutReplay(t *testing.T) {
	s, lock, p, raw, d, _ := intrusionAdvanceFixture(t)
	lock.Close()
	job := core.ID()
	body, _ := json.Marshal(map[string]any{"job_id": job, "version": "", "settings": map[string]any{"transaction_id": p.ID, "plan_sha256": hardeningJournalDigest(raw)}})
	var calls atomic.Int32
	inner := s.Handler()
	firstCode := make(chan int, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// Private harness only: run the actual Root handler to its durable
			// result, then drop the TCP connection before returning that result.
			recorder := httptest.NewRecorder()
			inner.ServeHTTP(recorder, r)
			firstCode <- recorder.Code
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Post(server.URL+"/v1/software/intrusion-prevention/recover", "application/json", bytes.NewReader(body))
	if response != nil {
		response.Body.Close()
	}
	if err == nil || <-firstCode != 200 || calls.Load() != 1 {
		t.Fatal("first result was not committed then lost", err, calls.Load())
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	writes := []int{len(d.Scalars), len(d.Templates), d.Checks, d.Applies}
	response, err = client.Post(server.URL+"/v1/software/intrusion-prevention/recover", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	result, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || !strings.Contains(string(result), `"status":"recovered"`) || calls.Load() != 2 {
		t.Fatal(response.StatusCode, string(result), calls.Load())
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) || !reflect.DeepEqual(writes, []int{len(d.Scalars), len(d.Templates), d.Checks, d.Applies}) {
		t.Fatal("same recovery replayed mutation after lost reply")
	}
	inventory, err := s.intrusionJournalInventoryRead()
	record := inventory.Records[p.ID]
	if err != nil || len(inventory.Records) != 1 || record.RecoveryJobID != job || record.PlanSHA256 != hardeningJournalDigest(raw) || record.State != "rolled_back" {
		t.Fatal("original recovery receipt changed", record, err)
	}
}

func TestIntrusionDirectUpdateCannotBypassOriginalTaskWithPlainManifestRewrite(t *testing.T) {
	s, _, calls := intrusionInspectionFixture(t)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if err := s.updateSoftware(context.Background(), "intrusion-prevention", intrusionTransactionVersion, func(string) {}); err == nil || *calls != 0 || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("direct update bypassed original-job protocol", err, *calls)
	}
}

func TestIntrusionHTTPBoundsOriginalRecoveryWithoutCallerDeadline(t *testing.T) {
	s, lock, p, raw, _, _ := intrusionAdvanceFixture(t)
	lock.Close()
	original := s.Config.Run
	calls := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 90*time.Second {
			t.Error("normal Root HTTP work has no bounded server deadline")
		}
		calls++
		return original(ctx, name, args...)
	}
	body, _ := json.Marshal(map[string]any{"job_id": core.ID(), "settings": map[string]any{"transaction_id": p.ID, "plan_sha256": hardeningJournalDigest(raw)}})
	request := httptest.NewRequest(http.MethodPost, "/v1/software/intrusion-prevention/recover", bytes.NewReader(body))
	if _, ok := request.Context().Deadline(); ok {
		t.Fatal("fixture accidentally supplied caller deadline")
	}
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, request)
	if response.Code != 200 || calls == 0 {
		t.Fatal("original recovery did not exercise bounded real handler", response.Code, response.Body.String(), calls)
	}
}
