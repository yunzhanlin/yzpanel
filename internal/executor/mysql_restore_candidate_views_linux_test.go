//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Fresh fixture only. It does not rewrite or reopen a real historical attempt.
func wholeViewCandidateFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, mysqlOverwriteJournal, mysqlRehearsalRecord) {
	t.Helper()
	fs, j, r := wholeCandidateFixture(t)
	if e := os.Remove(filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")); e != nil {
		t.Fatal(e)
	}
	// This new fixture has one actual modeled view. Update every original
	// source/request binding together; a zero-view provenance is not permission
	// to accept a one-view validation (the first QA run correctly rejected it).
	provenance := *j.Operation.Backup.Provenance
	owner := core.DatabaseBackupDefiner{User: "root", Host: "localhost"}
	objects, e := core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1, Views: 1, Definers: []core.DatabaseBackupDefiner{owner}})
	if e != nil {
		t.Fatal(e)
	}
	provenance.StoredObjectsJSON = objects
	j.Operation.Backup.Provenance = &provenance
	j.Restore.Plan.Operation = j.Operation
	j.Restore.Plan.Request.Backup = j.Operation.Backup
	j.Restore.Plan.CurrentTargetAuthorization.Roots = []core.DatabaseBackupDefiner{owner}
	j.Restore.Plan.Binding = restoreRehearsalPlanBinding(j.Restore.Plan)
	r.Request = j.Restore.Plan.Request
	r.Binding = mysqlRehearsalBinding(r.Request)
	r.PID, r.StartTime, r.UID, r.InvocationID = 42, 81, 65534, core.ID()
	r.StateIdentity = &mysqlRehearsalStateIdentity{State: mysqlRehearsalNode{Device: 1, Inode: 2, UID: 65534, GID: 65534, Mode: 0040700}}
	r.Validation.Views = 1
	j.Restore.Data.Before.Views = 1
	j.Before = mysqlWholeImageFingerprint(j.Restore.Data.Before)
	j.Imported = mysqlWholeImageFingerprint(*r.Validation)
	if e := writeJSON(filepath.Join(fs.Registry, r.Request.AttemptID, "record.json"), r); e != nil {
		t.Fatal(e)
	}
	if !validMySQLWholeRestoreCandidate(mysqlWholeRestoreCandidate{Format: 1, PlanBinding: j.Restore.Plan.Binding, Record: r}, j.Restore.Plan) {
		t.Fatal("new private fixture incompatible with its explicit source conditions")
	}
	return fs, j, r
}

func TestMySQLWholeCandidateViewsPublicationAndReadOnlyReentry(t *testing.T) {
	fs, j, r := wholeViewCandidateFixture(t)
	checks, queries := 0, 0
	query := func(string) (string, error) {
		queries++
		return "[\"local_view\",1,\"id\"]\n[\"local_view\",2,\"label\"]", nil
	}
	attest := func(context.Context) error { checks++; return nil }
	h, e := saveMySQLWholeCandidateViewsUsing(t.Context(), fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, query, query, attest)
	if e != nil || checks != 2 || queries != 2 {
		t.Fatalf("new complete candidate: %s %d %d %v", h, checks, queries, e)
	}
	j.Restore.Data.CandidateSHA = h
	c, e := readMySQLWholeRestoreCandidateAt(fs.Data.Plans, j)
	if e != nil || c.Format != 2 || c.Views.Before != j.Restore.Data.Before || len(c.Views.Original) != 1 || !reflect.DeepEqual(c.Views.Original, c.Views.Selected) {
		t.Fatal("sealed original/selected columns missing", e)
	}
	name := filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")
	old, _ := os.ReadFile(name)
	// The mutable native record may subsequently be retired; original sealed
	// evidence remains observational without another login or current capture.
	changed := r
	changed.Phase = "stopped"
	_ = writeJSON(filepath.Join(fs.Registry, r.Request.AttemptID, "record.json"), changed)
	again, e := saveMySQLWholeCandidateViewsUsing(t.Context(), fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, nil, nil, nil)
	now, _ := os.ReadFile(name)
	if e != nil || again != h || !reflect.DeepEqual(old, now) || checks != 2 || queries != 2 {
		t.Fatal("existing candidate reobserved/refreshed", e)
	}
}

func TestMySQLWholeCandidateViewsRejectCaptureDrift(t *testing.T) {
	for _, kind := range []string{"first-attestation", "last-attestation", "record-drift", "source-missing", "selected-missing", "context-cancelled"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, r := wholeViewCandidateFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "context-cancelled" {
				cancel()
			}
			calls := 0
			attest := func(context.Context) error {
				calls++
				if kind == "first-attestation" || kind == "last-attestation" && calls == 2 {
					return errors.New("original invocation changed")
				}
				return nil
			}
			original := func(string) (string, error) {
				if kind == "record-drift" {
					changed := r
					changed.InvocationID = core.ID()
					_ = writeJSON(filepath.Join(fs.Registry, r.Request.AttemptID, "record.json"), changed)
				}
				if kind == "source-missing" {
					return "", nil
				}
				return `["v",1,"a"]`, nil
			}
			selected := func(string) (string, error) {
				if kind == "selected-missing" {
					return "", nil
				}
				return `["v",1,"a"]`, nil
			}
			if _, e := saveMySQLWholeCandidateViewsUsing(ctx, fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, original, selected, attest); e == nil {
				t.Fatal("unbound source published")
			}
			if _, e := os.Lstat(filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")); !os.IsNotExist(e) {
				t.Fatal("failed capture left a candidate")
			}
		})
	}
}

func TestMySQLWholeCandidateViewsLegacyNeverGetsNewPermission(t *testing.T) {
	fs, j, r := wholeCandidateFixture(t)
	path := filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")
	old, _ := os.ReadFile(path)
	if _, e := saveMySQLWholeCandidateViewsUsing(t.Context(), fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, nil, nil, nil); e == nil {
		t.Fatal("legacy candidate silently upgraded from current data")
	}
	now, _ := os.ReadFile(path)
	if !reflect.DeepEqual(old, now) || verifyMySQLWholeRestoreCandidateAt(fs.Data.Plans, j) != nil {
		t.Fatal("legacy candidate bytes or compatibility changed")
	}
	var c mysqlWholeRestoreCandidate
	_ = json.Unmarshal(old, &c)
	c.Views = &mysqlWholeRestoreViews{}
	if validMySQLWholeRestoreCandidate(c, j.Restore.Plan) {
		t.Fatal("format1 acquired a view allowance")
	}
}

func TestMySQLWholeCandidateViewsRejectSealOrBeforeImageReplacement(t *testing.T) {
	for _, kind := range []string{"columns", "before", "missing-pid", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, r := wholeViewCandidateFixture(t)
			query := func(string) (string, error) { return `["v",1,"a"]`, nil }
			h, e := saveMySQLWholeCandidateViewsUsing(t.Context(), fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, query, query, func(context.Context) error { return nil })
			if e != nil {
				t.Fatal(e)
			}
			j.Restore.Data.CandidateSHA = h
			path := filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")
			raw, _ := os.ReadFile(path)
			var c mysqlWholeRestoreCandidate
			_ = json.Unmarshal(raw, &c)
			switch kind {
			case "columns":
				c.Views.Selected[0].Columns[0] = "other"
			case "before":
				c.Views.Before.RowSum = core.Hash("unrelated original image")
			case "missing-pid":
				c.Record.PID = 0
			}
			changed, _ := json.Marshal(c)
			if kind == "unknown-field" {
				changed = append(changed[:len(changed)-1], []byte(`,"arbitrary_allowance":true}`)...)
			}
			_ = os.WriteFile(path, changed, 0600)
			if kind != "columns" {
				j.Restore.Data.CandidateSHA = core.Hash(string(changed))
			}
			if verifyMySQLWholeRestoreCandidateAt(fs.Data.Plans, j) == nil {
				t.Fatal("changed candidate accepted")
			}
		})
	}
}

func TestMySQLWholeCandidateCredentialUsesOriginalSecretContract(t *testing.T) {
	dir := privateFixtureDir(t)
	plan := mysqlRehearsalPlan{Administrator: "private_fixture_admin", Socket: "/run/panel-private-fixture/mysql.sock"}
	secret := core.ID() + core.ID()
	config := "[client]\nprotocol=SOCKET\nuser=" + mysqlRehearsalClientUser(plan) + "\npassword=" + secret + "\nsocket=" + plan.Socket + "\n"
	path := filepath.Join(dir, "root.cnf")
	if e := os.WriteFile(path, []byte(config), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verifyMySQLWholeCandidateCredentialAt(dir, plan, core.Hash(secret)); e != nil {
		t.Fatal("original decoded credential rejected", e)
	}
	if e := verifyMySQLWholeCandidateCredentialAt(dir, plan, core.Hash(config)); e == nil {
		t.Fatal("whole-file hash substituted for original credential contract")
	}
	changed := plan
	changed.Socket = "/run/other/mysql.sock"
	if e := verifyMySQLWholeCandidateCredentialAt(dir, changed, core.Hash(secret)); e == nil {
		t.Fatal("endpoint changed")
	}
	other := filepath.Join(dir, "other.cnf")
	_ = os.WriteFile(other, []byte(config), 0600)
	_ = os.Remove(path)
	_ = os.Symlink(other, path)
	if e := verifyMySQLWholeCandidateCredentialAt(dir, plan, core.Hash(secret)); e == nil {
		t.Fatal("linked credential accepted")
	}
}

func TestMySQLWholeCandidateViewCaptureRequiresQuiescentOwnedClient(t *testing.T) {
	for _, kind := range []string{"missing-query", "missing-command", "missing-projection", "prepared", "rollback-scope"} {
		t.Run(kind, func(t *testing.T) {
			client := mysqlBackupClient{query: func(string) (string, error) { t.Fatal("unauthorized query"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { t.Fatal("unauthorized command"); return nil }, maintenance: &mysqlMaintenancePrivilegeProjection{phase: "quiescent"}}
			switch kind {
			case "missing-query":
				client.query = nil
			case "missing-command":
				client.command = nil
			case "missing-projection":
				client.maintenance = nil
			case "prepared":
				client.maintenance.phase = "prepared"
			case "rollback-scope":
				client.maintenance.rollback = &mysqlRollbackViewScope{}
			}
			_, e := saveMySQLWholeRestoreCandidateViewsAt(t.Context(), mysqlWholeRestoreLifecycleFS{}, mysqlRestoreRehearsalPlan{}, mysqlRehearsalRecord{}, client)
			if e == nil || !strings.Contains(e.Error(), "没有已持有的完整静止客户端") {
				t.Fatal("missing early ownership fence", e)
			}
		})
	}
}
