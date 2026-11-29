//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func unacceptedRestoreFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, core.DatabaseOperation) {
	t.Helper()
	fs, op := wholeNoWorkFixture(t)
	if e := os.Remove(filepath.Join(fs.Data.Authority.Jobs, op.JobID+".json")); e != nil {
		t.Fatal(e)
	}
	return fs, op
}

func TestMySQLRestoreAbortMissingAdmissionClosesSameOriginal(t *testing.T) {
	fs, op := unacceptedRestoreFixture(t)
	a := fs.Data.Authority
	manifest := filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json")
	before, _ := os.ReadFile(manifest)
	calls := 0
	r, e := abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error { calls++; return nil })
	if e != nil || calls != 3 || core.ValidateDatabaseRestoreNoWork(op, r) != nil {
		t.Fatal("missing original did not close", e, r, calls)
	}
	var job mysqlJob
	if e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		t.Fatal(e)
	}
	if job.DispatchAbort == nil || !validMySQLRestoreDispatchAbort(op, *job.DispatchAbort) || !sameOverwriteOperation(op, job.Operation) {
		t.Fatal("original cancellation provenance absent")
	}
	paths := []string{filepath.Join(a.Jobs, op.JobID+".json"), filepath.Join(a.Guards, op.JobID+".no-work.json"), manifest}
	kept := map[string][]byte{}
	for _, p := range paths {
		kept[p], _ = os.ReadFile(p)
	}
	changed := op.Database
	changed.Revision++
	if e = writeJSON(manifest, changed); e != nil {
		t.Fatal(e)
	}
	view, e := abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed original re-fenced later business"); return nil })
	if e != nil || !reflect.DeepEqual(view, r) {
		t.Fatal("same original did not stay closed", e)
	}
	for _, p := range paths[:2] {
		after, _ := os.ReadFile(p)
		if !bytes.Equal(after, kept[p]) {
			t.Fatal("old closure rewritten", p)
		}
	}
	if !bytes.Equal(before, kept[manifest]) {
		t.Fatal("original manifest changed during cancellation")
	}
	if pending, e := mysqlDispatchAbortPendingAt(a, job); e != nil || pending {
		t.Fatal("completed cancellation retains references", e)
	}
}

func TestMySQLRestoreAbortIntentBeforeNoWorkAndExplicitReentry(t *testing.T) {
	fs, op := unacceptedRestoreFixture(t)
	a := fs.Data.Authority
	calls := 0
	_, e := abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error {
		calls++
		if calls == 2 {
			return errors.New("producer still alive at no-work fence")
		}
		return nil
	})
	if e == nil {
		t.Fatal("unconfirmed original falsely closed")
	}
	var j mysqlJob
	if e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &j); e != nil || j.DispatchAbort == nil || j.Result.DatabaseStatus != "needs_attention" {
		t.Fatal("durable original cancellation intent missing", e)
	}
	abort := *j.DispatchAbort
	if pending, e := mysqlDispatchAbortPendingAt(a, j); e != nil || !pending {
		t.Fatal("partial cancellation released archive/runtime", e)
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), a, op.Server.ID, core.ID()); e == nil {
		t.Fatal("partial cancellation surrendered instance")
	}
	late, e := observeMySQLDispatchAbortAt(a, j)
	if e != nil || late.State != "failed" || late.DatabaseStatus != "needs_attention" {
		t.Fatal("late admission can no longer observe original", e)
	}
	if r, e := abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error { return nil }); e != nil || core.ValidateDatabaseRestoreNoWork(op, r) != nil {
		t.Fatal("same original cancellation cannot resume", e)
	}
	if e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &j); e != nil || *j.DispatchAbort != abort {
		t.Fatal("cancelled ID/boot/time replaced", e)
	}
}

func TestMySQLRestoreAbortNeverAdoptsAcceptedOrDamagedState(t *testing.T) {
	for _, kind := range []string{"accepted-queued", "accepted-running", "accepted-failed", "foreign-job", "admin", "plan", "before-archive", "changed-revision", "damaged-job", "dangling-job", "first-fence", "legacy"} {
		t.Run(kind, func(t *testing.T) {
			fs, op := unacceptedRestoreFixture(t)
			a := fs.Data.Authority
			path := filepath.Join(a.Jobs, op.JobID+".json")
			accepted := strings.HasPrefix(kind, "accepted-")
			switch kind {
			case "accepted-queued", "accepted-running", "accepted-failed":
				_ = writeJSON(path, mysqlJob{Operation: op, Result: core.DatabaseResult{State: strings.TrimPrefix(kind, "accepted-"), Error: "original accepted task"}})
			case "foreign-job":
				changed := op
				changed.Server.Name = "foreign payload"
				_ = writeJSON(path, mysqlJob{Operation: changed, Result: core.DatabaseResult{State: "queued"}})
			case "admin":
				_ = os.WriteFile(filepath.Join(a.Guards, op.JobID+".administrator.json"), []byte("{}"), 0600)
			case "plan":
				_ = os.WriteFile(filepath.Join(fs.Data.Plans, op.JobID+".json"), []byte("{}"), 0600)
			case "before-archive":
				_ = os.WriteFile(filepath.Join(a.Backups, op.Server.ID, op.JobID+".sql"), []byte("old"), 0600)
			case "changed-revision":
				changed := op.Database
				changed.Revision++
				_ = writeJSON(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"), changed)
			case "damaged-job":
				_ = os.WriteFile(path, []byte("{} broken"), 0600)
			case "dangling-job":
				_ = os.Symlink(path+".missing", path)
			case "legacy":
				op.Restore.Format = 1
				op.Restore.DisconnectInstanceClients = false
				op.Restore.LockInstanceAccounts = false
			}
			before, _ := os.ReadFile(path)
			r, e := abortUnacceptedMySQLRestoreAt(t.Context(), fs, op, func(context.Context) error {
				if accepted {
					t.Fatal("accepted original was cancelled")
				}
				if kind == "first-fence" {
					return errors.New("live original")
				}
				return nil
			})
			if accepted {
				if e != nil || r.State != strings.TrimPrefix(kind, "accepted-") {
					t.Fatal(e, r)
				}
			} else if e == nil {
				t.Fatal("unsafe missing admission adopted")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("existing or unprovable original overwritten")
			}
			if _, e = readMySQLWholeNoWorkAt(a, op); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("unsafe closure proof published", e)
			}
		})
	}
}

func TestMySQLRestoreAdmissionLockRejectsBusyLinksAndMode(t *testing.T) {
	for _, kind := range []string{"busy", "symlink", "hardlink", "mode", "normal"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			id := core.ID()
			path := filepath.Join(base, id+".admission.lock")
			switch kind {
			case "busy":
				f, e := lockMySQLJobAdmissionAt(base, id)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
			case "symlink":
				_ = os.Symlink(path+".missing", path)
			case "hardlink":
				_ = os.WriteFile(path+".old", nil, 0600)
				_ = os.Link(path+".old", path)
			case "mode":
				_ = os.WriteFile(path, nil, 0644)
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				} // Defeat the QA parent's 0077 umask explicitly.
			}
			f, e := lockMySQLJobAdmissionAt(base, id)
			if f != nil {
				f.Close()
			}
			if (e == nil) != (kind == "normal") {
				t.Fatal(kind, e)
			}
		})
	}
}

func TestMySQLRestoreAbortHTTPStrictBindingAndLostReply(t *testing.T) {
	fs, op := unacceptedRestoreFixture(t)
	mux := http.NewServeMux()
	calls := 0
	mux.HandleFunc("POST /v1/databases/restore-aborts/{id}", mysqlRestoreAbortHandler(func(c context.Context, in core.DatabaseOperation) (core.DatabaseResult, error) {
		calls++
		return abortUnacceptedMySQLRestoreAt(c, fs, in, func(context.Context) error { return nil })
	}))
	for _, kind := range []string{"wrong-id", "unknown-field", "legacy", "normal", "repeat"} {
		t.Run(kind, func(t *testing.T) {
			input := op
			if kind == "legacy" {
				c := *op.Restore
				c.Format = 1
				c.DisconnectInstanceClients = false
				c.LockInstanceAccounts = false
				input.Restore = &c
			}
			raw, _ := json.Marshal(input)
			id := op.JobID
			if kind == "wrong-id" {
				id = core.ID()
			}
			if kind == "unknown-field" {
				raw = append(raw[:len(raw)-1], []byte(`,"execute":true}`)...)
			}
			req := httptest.NewRequest("POST", "/v1/databases/restore-aborts/"+id, bytes.NewReader(raw))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if kind == "normal" || kind == "repeat" {
				var result core.DatabaseResult
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || core.ValidateDatabaseRestoreNoWork(op, result) != nil {
					t.Fatal(w.Code, w.Body.String())
				}
			} else if w.Code != 400 {
				t.Fatal("invalid original accepted", w.Code)
			}
		})
	}
	if calls != 2 {
		t.Fatal("invalid body reached mutation", calls)
	}
}
