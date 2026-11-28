package core

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRecoveryExportMemoryRejectionRequiresClosedBoundResponse(t *testing.T) {
	v := RecoveryExport{ID: ID(), State: "reserved", Phase: "waiting_executor"}
	code := RecoveryExportMemoryRejectionCode
	valid := `{"error":"private-export-password must not be forwarded","code":"` + code + `","operation_id":"` + v.ID + `"}`
	for _, c := range []struct {
		name, body string
		status     int
		memory     bool
	}{
		{"bound", valid, 409, true},
		{"wrong-id", strings.ReplaceAll(valid, v.ID, ID()), 409, false},
		{"wrong-status", valid, 503, false},
		{"unknown-code", strings.ReplaceAll(valid, code, "future-code"), 409, false},
		{"legacy-message", `{"error":"恢复集合加解密内存不足或无法确认"}`, 409, false},
		{"duplicate-code", strings.TrimSuffix(valid, "}") + `,"code":"` + code + `"}`, 409, false},
		{"extra-field", strings.TrimSuffix(valid, "}") + `,"retry":true}`, 409, false},
		{"wrong-type", strings.Replace(valid, `"error":"private-export-password must not be forwarded"`, `"error":{}`, 1), 409, false},
		{"empty-error", strings.Replace(valid, "private-export-password must not be forwarded", "", 1), 409, false},
		{"trailing-json", valid + `{}`, 409, false},
		{"too-large", strings.Replace(valid, "private-export-password must not be forwarded", strings.Repeat("x", 4096), 1), 409, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: c.status, Body: io.NopCloser(strings.NewReader(c.body)), Header: make(http.Header)}, nil
			})}}
			var out RecoveryExport
			err := ex.Call(context.Background(), "POST", "/v1/recovery-exports", nil, &out)
			if err == nil {
				t.Fatal("error response accepted as success")
			}
			got := recoveryExportDispatchError(v, err, "uncertain-original-operation")
			if (got.Phase == "waiting_memory") != c.memory || got.ID != v.ID || got.State != v.State || strings.Contains(got.Error, "private-export-password") {
				t.Fatal(got)
			}
			if c.memory && got.Error != recoveryExportMemoryNotice || !c.memory && got.Error != "uncertain-original-operation" {
				t.Fatal("untrusted error body influenced user notice", got)
			}
		})
	}
}

func TestRecoveryExportMemoryWaitPreservesObservationAndExplicitRetry(t *testing.T) {
	s := testStore(t)
	b := recoveryExportTestBackup(t, s)
	v, err := s.ReserveRecoveryExport(b.ID, false, "private-export-password", "original-memory-request", "admin")
	if err != nil {
		t.Fatal(err)
	}
	old := v
	v = recoveryExportDispatchError(v, &ExecutorHTTPError{Status: 409, Code: RecoveryExportMemoryRejectionCode, OperationID: v.ID}, "uncertain")
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	old.State, old.Phase = "interrupted", "control"
	old.UpdatedAt = time.Now().Add(time.Second).UTC().Format(time.RFC3339)
	if err = s.RecordRecoveryExportObservation(old); err != nil {
		t.Fatal(err)
	}
	still, err := s.RecoveryExport(v.ID)
	if err != nil || still != v {
		t.Fatal("historical interruption erased explicit memory rejection", still, err)
	}
	foreign := old
	foreign.Backup.SHA256 = Hash("foreign")
	if err = s.RecordRecoveryExportObservation(foreign); err == nil {
		t.Fatal("foreign observation adopted")
	}
	// A lost explicit retry is uncertain again; it must not retain a known
	// no-dispatch claim from the preceding rejection.
	unknown := recoveryExportDispatchError(v, &ExecutorHTTPError{Status: 500, Message: "unknown"}, "uncertain retry")
	if unknown.Phase == "waiting_memory" || unknown.Error != "uncertain retry" {
		t.Fatal(unknown)
	}
	if err = s.RecordRecoveryExportStatus(unknown); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	// Simulated valid Root evidence of actual running supersedes the gate.
	running := v
	running.State, running.Phase, running.Error = "running", "control", ""
	if err = s.RecordRecoveryExportObservation(running); err != nil {
		t.Fatal(err)
	}
	got, _ := s.RecoveryExport(v.ID)
	if got != running {
		t.Fatal("new running evidence did not clear resource wait", got)
	}
	interrupted := running
	interrupted.State, interrupted.Error = "interrupted", "new real interruption"
	if err = s.RecordRecoveryExportObservation(interrupted); err != nil {
		t.Fatal(err)
	}
	got, _ = s.RecoveryExport(v.ID)
	if got != interrupted {
		t.Fatal("later interruption hidden", got)
	}
	var count int
	if err = s.DB.QueryRow("SELECT count(*) FROM recovery_exports").Scan(&count); err != nil || count != 1 {
		t.Fatal("another operation allocated", count, err)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "private-export-password") {
		t.Fatal("password retained")
	}
}
