//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func restoreDispatchFixture(t *testing.T) (string, mysqlRestoreRehearsalPlan, mysqlRehearsalPrivilegeContext) {
	t.Helper()
	_, j := restoreGuardFixture(t)
	p := j.Restore.Plan
	c, err := captureMySQLRehearsalPrivileges(p.Request, func(string) (string, error) { t.Fatal("no-definers fixture must not query SQL"); return "", nil })
	if err != nil {
		t.Fatal(err)
	}
	p.Format, p.CurrentTargetAuthorization = 3, c.SourceAuthorization
	p.Request.Privileges, err = mysqlRehearsalPrivilegeReferenceFor(p.Request, c)
	if err != nil {
		t.Fatal(err)
	}
	p.Binding = restoreRehearsalPlanBinding(p)
	base := privateFixtureDir(t)
	if err = writeJSON(filepath.Join(base, p.Operation.JobID+".privileges.json"), mysqlRestorePrivilegeEnvelope{Format: 1, Plan: p, Context: c}); err != nil {
		t.Fatal(err)
	}
	if err = writeJSON(filepath.Join(base, p.Operation.JobID+".json"), p); err != nil {
		t.Fatal(err)
	}
	return base, p, c
}

func TestMySQLRestoreDispatchConsumesOnlyOriginalFullContext(t *testing.T) {
	base, p, c := restoreDispatchFixture(t)
	names := []string{p.Operation.JobID + ".json", p.Operation.JobID + ".privileges.json"}
	before := map[string]string{}
	for _, n := range names {
		raw, _ := os.ReadFile(filepath.Join(base, n))
		before[n] = string(raw)
	}
	calls := 0
	run := func(_ context.Context, registry, backups string, in mysqlRehearsalRequest, got *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
		calls++
		if registry != "bound-registry" || backups != "bound-archives" || !reflect.DeepEqual(in, p.Request) || got == nil || !sameMySQLRehearsalPrivilegeContext(*got, c) {
			t.Fatal("dispatch replaced original request/context or private roots")
		}
		return mysqlRehearsalRecord{Request: in, Phase: "validated"}, nil
	}
	for range 2 {
		got, err := rehearseMySQLRestorePlanUsing(t.Context(), base, "bound-registry", "bound-archives", p, run)
		if err != nil || got.Phase != "validated" || got.Request.AttemptID != p.Request.AttemptID {
			t.Fatal("original observation dispatch", err)
		}
	}
	if calls != 2 {
		t.Fatal("dispatch count")
	}
	for _, n := range names {
		raw, _ := os.ReadFile(filepath.Join(base, n))
		if string(raw) != before[n] {
			t.Fatal("dispatch rewrote the original plan or context")
		}
	}
	uncertain := errors.New("original importer lost acknowledgement")
	calls = 0
	got, err := rehearseMySQLRestorePlanUsing(t.Context(), base, "bound-registry", "bound-archives", p, func(_ context.Context, _, _ string, in mysqlRehearsalRequest, got *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
		calls++
		return mysqlRehearsalRecord{Request: in, Phase: "importing"}, uncertain
	})
	if calls != 1 || !errors.Is(err, uncertain) || got.Request.AttemptID != p.Request.AttemptID || got.Phase != "importing" {
		t.Fatal("uncertain importer was retried or replaced", calls, err)
	}
}

func TestMySQLRestoreDispatchRefusesMissingOrChangedPublicationBeforeSQL(t *testing.T) {
	for _, fault := range []string{"missing-plan", "missing-context", "broken-plan", "broken-context", "other-plan", "other-envelope", "cancelled", "invalid-plan", "nil-runner"} {
		t.Run(fault, func(t *testing.T) {
			base, p, c := restoreDispatchFixture(t)
			planFile, contextFile := filepath.Join(base, p.Operation.JobID+".json"), filepath.Join(base, p.Operation.JobID+".privileges.json")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			var run mysqlRestoreRehearsalRunner = func(context.Context, string, string, mysqlRehearsalRequest, *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
				calls++
				return mysqlRehearsalRecord{}, nil
			}
			var err error
			switch fault {
			case "missing-plan":
				err = os.Remove(planFile)
			case "missing-context":
				err = os.Remove(contextFile)
			case "broken-plan":
				err = os.WriteFile(planFile, []byte("{"), 0600)
			case "broken-context":
				err = os.WriteFile(contextFile, []byte("{"), 0600)
			case "other-plan", "other-envelope":
				other := p
				other.CreatedAt = "2026-10-01T00:00:00Z"
				other.Binding = restoreRehearsalPlanBinding(other)
				if !validRestoreRehearsalPlan(other) || other.Binding == p.Binding {
					t.Fatal("independently valid other plan fixture")
				}
				if fault == "other-plan" {
					err = writeJSON(planFile, other)
				} else {
					err = writeJSON(contextFile, mysqlRestorePrivilegeEnvelope{Format: 1, Plan: other, Context: c})
				}
			case "cancelled":
				cancel()
			case "invalid-plan":
				p.Request.AttemptID = core.ID()
			case "nil-runner":
				run = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			before := map[string][]byte{}
			for _, name := range []string{planFile, contextFile} {
				before[name], _ = os.ReadFile(name)
			}
			if _, err = rehearseMySQLRestorePlanUsing(ctx, base, "must-not-start", "must-not-read", p, run); err == nil || calls != 0 {
				t.Fatal("changed publication reached SQL or legacy fallback", err, calls)
			}
			for name, want := range before {
				after, _ := os.ReadFile(name)
				if !reflect.DeepEqual(after, want) {
					t.Fatal("refusal rewrote original evidence")
				}
			}
		})
	}
}

func TestMySQLRestoreDispatchKeepsLegacyPlanWithoutNewCapture(t *testing.T) {
	_, j := restoreGuardFixture(t)
	for _, format := range []int{1, 2} {
		p := j.Restore.Plan
		if format == 2 {
			c, err := captureMySQLRehearsalPrivileges(p.Request, func(string) (string, error) { t.Fatal("fixture query"); return "", nil })
			if err != nil {
				t.Fatal(err)
			}
			p.Format, p.CurrentTargetAuthorization = 2, c.SourceAuthorization
			p.Binding = restoreRehearsalPlanBinding(p)
		}
		calls := 0
		_, err := rehearseMySQLRestorePlanUsing(t.Context(), "/no-new-envelope", "old-registry", "old-archives", p, func(_ context.Context, _, _ string, in mysqlRehearsalRequest, c *mysqlRehearsalPrivilegeContext) (mysqlRehearsalRecord, error) {
			calls++
			if c != nil || in.Privileges != nil {
				t.Fatal("old plan promoted to a new context")
			}
			x, _ := json.Marshal(in)
			y, _ := json.Marshal(p.Request)
			if string(x) != string(y) {
				t.Fatal("legacy original request changed")
			}
			return mysqlRehearsalRecord{}, nil
		})
		if err != nil || calls != 1 {
			t.Fatal("legacy flow requires new publication", err)
		}
	}
}
