//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emptyPrivilegeFixture(t *testing.T) (mysqlRehearsalRequest, mysqlRehearsalPrivilegeContext) {
	t.Helper()
	in := authorizationRequest(t)
	c, e := captureMySQLRehearsalPrivileges(in, func(string) (string, error) { t.Fatal("empty inventory must not query SQL"); return "", nil })
	if e != nil {
		t.Fatal(e)
	}
	in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
	if e != nil {
		t.Fatal(e)
	}
	return in, c
}

func TestMySQLRehearsalPrivilegeReferenceDoesNotChangeOriginalContext(t *testing.T) {
	in, c := emptyPrivilegeFixture(t)
	if e := verifyMySQLRehearsalPrivilegeReference(in, c); e != nil {
		t.Fatal(e)
	}
	plain := in
	plain.Privileges = nil
	if c.RequestBinding != mysqlRehearsalBinding(plain) || mysqlRehearsalBinding(in) == c.RequestBinding {
		t.Fatal("circular or missing final reference binding")
	}
	for _, field := range []string{"attempt", "context", "graph", "administrator"} {
		t.Run(field, func(t *testing.T) {
			v := in
			r := *in.Privileges
			v.Privileges = &r
			switch field {
			case "attempt":
				v.AttemptID = core.ID()
			case "context":
				r.ContextBinding = core.Hash("another context")
			case "graph":
				r.GraphSHA256 = core.Hash("another graph")
			case "administrator":
				r.Administrator = "pr_" + strings.Repeat("a", 24)
			}
			if verifyMySQLRehearsalPrivilegeReference(v, c) == nil {
				t.Fatal("original reference replaced")
			}
		})
	}
	p, e := planMySQLRehearsal(in)
	if e != nil || p.Administrator != in.Privileges.Administrator {
		t.Fatal("private client not bound", e)
	}
	for _, bad := range []string{"root", "pr_" + strings.Repeat("g", 24), "pr_" + strings.Repeat("a", 23), "pr_" + strings.Repeat("a", 25)} {
		r := *in.Privileges
		r.Administrator = bad
		if validMySQLRehearsalPrivilegeReference(&r) {
			t.Fatal("invalid administrator accepted")
		}
	}
}

func TestMySQLRestorePrivilegeEnvelopeRecoversOriginalPublication(t *testing.T) {
	_, j := restoreGuardFixture(t)
	base := privateFixtureDir(t) // A plan registry is separate from overwrite journals.
	p := j.Restore.Plan
	c, e := captureMySQLRehearsalPrivileges(p.Request, func(string) (string, error) { t.Fatal("fixture SQL"); return "", nil })
	if e != nil {
		t.Fatal(e)
	}
	p.Format = 3
	p.CurrentTargetAuthorization = c.SourceAuthorization
	p.Request.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(p.Request, c)
	if e != nil {
		t.Fatal(e)
	}
	p.Binding = restoreRehearsalPlanBinding(p)
	raw, _ := json.Marshal(mysqlRestorePrivilegeEnvelope{Format: 1, Plan: p, Context: c})
	if e = atomicWrite(filepath.Join(base, p.Operation.JobID+".privileges.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(base, p.Operation.JobID+".privileges.json"))
	got, e := prepareRestoreRehearsalPlanWithPrivilegesAt(context.Background(), base, "/not-opened", p.Operation, false)
	if e != nil || got.Binding != p.Binding || got.Request.AttemptID != p.Request.AttemptID {
		t.Fatal("publication recaptured original attempt", e)
	}
	after, _ := os.ReadFile(filepath.Join(base, p.Operation.JobID+".privileges.json"))
	if string(before) != string(after) {
		t.Fatal("original context rewritten")
	}
	// Legacy dispatch observes the same immutable plan; it must not downgrade it.
	got, e = prepareRestoreRehearsalPlanAt(context.Background(), base, "/not-opened", p.Operation, false)
	if e != nil || got.Binding != p.Binding {
		t.Fatal("original plan downgraded", e)
	}
	if e = os.Remove(filepath.Join(base, p.Operation.JobID+".privileges.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = prepareRestoreRehearsalPlanWithPrivilegesAt(context.Background(), base, "/not-opened", p.Operation, false); e == nil {
		t.Fatal("missing original context silently recreated")
	}
}

func TestMySQLRestorePrivilegeGuardKeepsRuntimeReference(t *testing.T) {
	base, j := restoreGuardFixture(t)
	c, e := captureMySQLRehearsalPrivileges(j.Restore.Plan.Request, func(string) (string, error) { return "", nil })
	if e != nil {
		t.Fatal(e)
	}
	j.Restore.Plan.Format = 3
	j.Restore.Plan.CurrentTargetAuthorization = c.SourceAuthorization
	j.Restore.Plan.Request.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(j.Restore.Plan.Request, c)
	if e != nil {
		t.Fatal(e)
	}
	j.Restore.Plan.Binding = restoreRehearsalPlanBinding(j.Restore.Plan)
	// A new guard is a new durable intent, not an upgrade of an existing one.
	fresh := privateFixtureDir(t)
	if e = saveOverwriteJournal(fresh, j); e != nil {
		t.Fatal(e)
	}
	refs, e := mysqlReplacementReferencesAt(fresh, j.Operation.Server.ReleaseID)
	if e != nil || len(refs) != 1 || refs[0].ID != j.Operation.JobID {
		t.Fatal("new reference lost runtime", refs, e)
	}
	if e = saveOverwriteJournal(base, j); e == nil {
		t.Fatal("existing old guard replaced by a new permission plan")
	}
}

func adminFixtureQueries(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (string, error) {
	ps, e := mysqlRehearsalAdministratorPrivileges(in, c)
	if e != nil {
		return "", e
	}
	lines := []string{strings.Repeat("Y", 31) + "\tN"}
	for _, p := range ps {
		b, _ := json.Marshal([]string{p, "Y"})
		lines = append(lines, string(b))
	}
	return strings.Join(append(lines, "1\t1"), "\n"), nil
}

func TestMySQLRehearsalAdministratorLostReplyAndNoReplay(t *testing.T) {
	in, c := emptyPrivilegeFixture(t)
	password := core.Hash("private test secret")
	root := privateFixtureDir(t)
	ready := false
	writes := 0
	rec := mysqlRehearsalRecord{Format: 2, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: core.Hash("program"), CredentialSHA256: core.Hash(password), Phase: "starting", AdministratorPhase: "prepared", CreatedAt: core.Now(), UpdatedAt: core.Now()}
	auth := func(string) (string, error) {
		if !ready {
			return "", errors.New("not yet")
		}
		return adminFixtureQueries(in, c)
	}
	bootstrap := func(sql string) (string, error) {
		writes++
		saved, e := readMySQLRehearsal(root, in)
		if e != nil || saved.AdministratorPhase != "creating" || saved.AdministratorIntentSHA256 != core.Hash(sql) {
			t.Fatal("SQL before durable creating", e)
		}
		ready = true
		return "", errors.New("response lost after real effects")
	}
	if e := ensureMySQLRehearsalAdministrator(root, in, c, password, &rec, bootstrap, auth); e != nil || writes != 1 || rec.AdministratorPhase != "ready" {
		t.Fatal("lost response not observed", e, writes)
	}
	intent := rec.AdministratorIntentSHA256
	if e := ensureMySQLRehearsalAdministrator(root, in, c, password, &rec, bootstrap, auth); e != nil || writes != 1 || rec.AdministratorIntentSHA256 != intent {
		t.Fatal("original CREATE replayed", e)
	}
}

func TestMySQLRehearsalAdministratorRejectsImplicitExtraDynamics(t *testing.T) {
	in, c := emptyPrivilegeFixture(t)
	sql, e := mysqlRehearsalAdministratorSQL(in, c, core.Hash("secret"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(sql, "GRANT ALL") {
		t.Fatal("ALL implicitly grants every registered dynamic privilege")
	}
	raw, e := adminFixtureQueries(in, c)
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(raw, "\n")
	lines = append(lines[:len(lines)-1], `["UNEXPECTED_ADMIN","Y"]`, "1\t1")
	if verifyMySQLRehearsalAdministrator(in, c, func(string) (string, error) { return strings.Join(lines, "\n"), nil }) == nil {
		t.Fatal("undeclared dynamic privileges accepted")
	}
}

func TestMySQLRehearsalAdministratorPartialFailureStaysOriginal(t *testing.T) {
	in, c := emptyPrivilegeFixture(t)
	root := privateFixtureDir(t)
	writes := 0
	ready := false
	rec := mysqlRehearsalRecord{Format: 2, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: core.Hash("program"), CredentialSHA256: core.Hash("private"), Phase: "starting", AdministratorPhase: "prepared", CreatedAt: core.Now(), UpdatedAt: core.Now()}
	auth := func(string) (string, error) {
		if !ready {
			return "", errors.New("partial")
		}
		return adminFixtureQueries(in, c)
	}
	bootstrap := func(string) (string, error) { writes++; return "", errors.New("disconnected") }
	if e := ensureMySQLRehearsalAdministrator(root, in, c, core.Hash("secret"), &rec, bootstrap, auth); e == nil || rec.AdministratorPhase != "creating" {
		t.Fatal("unknown creation treated ready")
	}
	intent := rec.AdministratorIntentSHA256
	if e := ensureMySQLRehearsalAdministrator(root, in, c, core.Hash("secret"), &rec, bootstrap, auth); e == nil || writes != 1 || rec.AdministratorIntentSHA256 != intent {
		t.Fatal("partial script repeated")
	}
	ready = true
	if e := ensureMySQLRehearsalAdministrator(root, in, c, core.Hash("secret"), &rec, bootstrap, auth); e != nil || writes != 1 {
		t.Fatal("original later complete observation refused", e)
	}
	// An administrator without a preceding original intent cannot be adopted.
	rec.AdministratorPhase, rec.AdministratorIntentSHA256 = "prepared", ""
	if e := ensureMySQLRehearsalAdministrator(root, in, c, core.Hash("secret"), &rec, bootstrap, auth); e == nil || writes != 1 {
		t.Fatal("preexisting administrator taken over")
	}
}
