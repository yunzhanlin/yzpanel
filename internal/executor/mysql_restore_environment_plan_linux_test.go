//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func completeEnvironmentFixture(t *testing.T, in mysqlRehearsalRequest) (mysqlRehearsalPrivilegeContext, mysqlAuthorizationQuery) {
	t.Helper()
	_, old := environmentFixture(t)
	env := *old.Environment
	env.RequestBinding = mysqlRehearsalPrivilegeRequestBinding(in)
	env.Schemas[0].Image.Database = in.Database.Name
	env.Schemas[0].Image.Version = in.Backup.Version
	env.ToolVersion = "mysqldump Ver " + in.Backup.Version + " for Linux"
	reader, role := core.DatabaseBackupDefiner{User: "dep_reader", Host: "localhost"}, core.DatabaseBackupDefiner{User: "dep_role", Host: "%"}
	extra := env.Schemas[0]
	extra.Image.Database = "z_dependency"
	extra.Image.Views = 1
	extra.Objects.Views = 1
	extra.Objects.Definers = []core.DatabaseBackupDefiner{reader}
	env.Schemas = append(env.Schemas, extra)
	env.Binding = mysqlEnvironmentBinding(env)
	query := func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return `["` + in.Backup.Version + `",0,0,""]`, nil
		}
		if sql == "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n" {
			return authorizationRows([]any{reader.User, reader.Host}, []any{role.User, role.Host}), nil
		}
		if sql == mysqlAuthorizationNodeSQL(reader, false) {
			return authorizationIdentity(reader) + "\n" + authorizationRows([]any{"role", role.User, role.Host, "N"}, []any{"default_role", role.User, role.Host}), nil
		}
		if sql == mysqlAuthorizationNodeSQL(role, false) {
			return authorizationIdentity(role) + "\n" + authorizationRows([]any{"database", "z_dependency", "YNNNNNNNNNNNNNNNYNN"}), nil
		}
		return "", errors.New("unhandled dependency query")
	}
	c, err := captureMySQLRehearsalPrivilegesMode(in, query, &env)
	if err != nil {
		t.Fatal(err)
	}
	return c, query
}

func TestMySQLDependencyInventoryWithoutMainDefiners(t *testing.T) {
	in := authorizationRequest(t)
	old, err := captureMySQLRehearsalPrivileges(in, func(string) (string, error) { t.Fatal("old no-definers snapshot queried SQL"); return "", nil })
	if err != nil || old.Graph.Mode != "no_definers" {
		t.Fatal(err)
	}
	c, query := completeEnvironmentFixture(t, in)
	if len(c.Graph.Roots) != 0 || len(c.Graph.Nodes) != 2 || c.Graph.Mode != mysqlAuthorizationDependencyInventory || c.SourceAuthorization.Nodes != 2 {
		t.Fatal("dependency principals omitted or fake archive roots", c)
	}
	in.Privileges, err = mysqlRehearsalPrivilegeReferenceFor(in, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyMySQLRehearsalPrivileges(in, c, query); err != nil {
		t.Fatal("full dependency graph cannot be observed", err)
	}
	if err = verifyMySQLRehearsalPrivileges(in, c, func(sql string) (string, error) {
		v, e := query(sql)
		if strings.Contains(sql, "FROM mysql.user WHERE") && strings.Contains(v, "dep_role") {
			v += "\n" + authorizationRows([]any{"dynamic", "BACKUP_ADMIN", "N"})
		}
		return v, e
	}); err == nil {
		t.Fatal("non-root dependency authorization drift omitted")
	}
	broken := c
	broken.Environment = nil
	broken.Binding = mysqlRehearsalPrivilegeBinding(broken)
	if validateMySQLRehearsalPrivileges(in, broken) == nil {
		t.Fatal("full inventory detached from environment")
	}
	for _, mandatory := range []string{"", "'dep_role'@'%'"} {
		got, e := observeMySQLRehearsalPrivilegesMode(in, func(sql string) (string, error) {
			if strings.Contains(sql, "@@version") {
				raw, _ := json.Marshal([]any{in.Backup.Version, 0, 1, mandatory})
				return string(raw), nil
			}
			return query(sql)
		}, true)
		if e != nil || got.Graph.Mode != mysqlAuthorizationDependencyInventory || len(got.Graph.Nodes) != 2 {
			t.Fatal("mandatory mode lost complete dependency inventory", e)
		}
	}
}

func preparationFixture(t *testing.T) (string, mysqlRestorePreparation, mysqlRestoreRehearsalPlan) {
	t.Helper()
	_, j := restoreGuardFixture(t)
	p := j.Restore.Plan
	intent := mysqlRestorePreparation{Format: 1, Operation: p.Operation, Request: p.Request, ConfirmedCurrentTarget: p.ConfirmedCurrentTarget, CreatedAt: p.CreatedAt, Phase: "capturing"}
	intent.Binding = mysqlRestorePreparationBinding(intent)
	if !validMySQLRestorePreparation(intent) {
		t.Fatal("intent fixture")
	}
	base := privateFixtureDir(t)
	if err := writeJSON(filepath.Join(base, p.Operation.JobID+".capture-intent.json"), intent); err != nil {
		t.Fatal(err)
	}
	return base, intent, p
}

func TestMySQLRestorePreparationUnknownCaptureDoesNotReplay(t *testing.T) {
	base, intent, p := preparationFixture(t)
	path := filepath.Join(base, p.Operation.JobID+".capture-intent.json")
	before, _ := os.ReadFile(path)
	calls := 0
	client := mysqlBackupClient{query: func(string) (string, error) { calls++; return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { calls++; return nil }}
	if _, err := prepareRestoreRehearsalPlanSourceAt(t.Context(), base, "/must-not-read-backup", privateFixtureDir(t), p.Operation, false, true, client); err == nil || calls != 0 {
		t.Fatal("uncertain original capture replayed", err, calls)
	}
	if _, err := prepareRestoreRehearsalPlanSourceAt(t.Context(), base, "/must-not-read-backup", "", p.Operation, false, false, client); err == nil || calls != 0 {
		t.Fatal("legacy dispatch bypassed original intent", err, calls)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("intent rewritten")
	}
	refs, err := mysqlRestorePreparationReferencesAt(t.Context(), base, p.Operation.Server.ReleaseID)
	if err != nil || len(refs) != 1 || refs[0].ID != p.Operation.JobID {
		t.Fatal("pending runtime reference", refs, err)
	}
	if err = checkMySQLBackupPreparationUseAt(t.Context(), base, p.Operation.Backup); err == nil {
		t.Fatal("pending source archive released")
	}
	other := p.Operation.Backup
	other.ID = core.ID()
	if err = checkMySQLBackupPreparationUseAt(t.Context(), base, other); err != nil {
		t.Fatal("unrelated archive blocked", err)
	}
	private := privateFixtureDir(t)
	if err = restorePreparationAttemptAbsent(private, intent); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(private, intent.Request.AttemptID), 0700); err != nil {
		t.Fatal(err)
	}
	if restorePreparationAttemptAbsent(private, intent) == nil {
		t.Fatal("partial attempt treated as absent")
	}
	wrong := p.Operation
	wrong.Database.Name = "changed"
	if closeUnstartedRestorePreparationAt(base, wrong) == nil {
		t.Fatal("different operation closed original intent")
	}
	if err = closeUnstartedRestorePreparationAt(base, p.Operation); err != nil {
		t.Fatal(err)
	}
	closedPath := filepath.Join(base, p.Operation.JobID+".capture-closed.json")
	closed, _ := os.ReadFile(closedPath)
	if err = closeUnstartedRestorePreparationAt(base, p.Operation); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(closedPath)
	if string(closed) != string(again) {
		t.Fatal("original closure refreshed")
	}
	refs, err = mysqlRestorePreparationReferencesAt(t.Context(), base, "")
	if err != nil || len(refs) != 0 {
		t.Fatal("closed intent still runtime owner", refs, err)
	}
	if err = checkMySQLBackupPreparationUseAt(t.Context(), base, p.Operation.Backup); err != nil {
		t.Fatal("closed source archive pinned", err)
	}
	after, _ = os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("closing rewrote original intent")
	}
}

func TestMySQLRestoreEnvironmentJointPlanRecoveryWithoutRecapture(t *testing.T) {
	base, intent, p := preparationFixture(t)
	c, _ := completeEnvironmentFixture(t, p.Request)
	p.Format = 3
	p.CurrentTargetAuthorization = c.SourceAuthorization
	var err error
	p.Request.Privileges, err = mysqlRehearsalPrivilegeReferenceFor(p.Request, c)
	if err != nil {
		t.Fatal(err)
	}
	p.Binding = restoreRehearsalPlanBinding(p)
	if !validRestoreRehearsalPlan(p) {
		t.Fatal("joint plan fixture")
	}
	environments := privateFixtureDir(t)
	if err = os.WriteFile(filepath.Join(environments, p.Request.AttemptID+".sql"), []byte("sql"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = writeJSON(filepath.Join(environments, p.Request.AttemptID+".json"), c.Environment); err != nil {
		t.Fatal(err)
	}
	envelopePath := filepath.Join(base, p.Operation.JobID+".privileges.json")
	if err = writeJSON(envelopePath, mysqlRestorePrivilegeEnvelope{Format: 1, Plan: p, Context: c}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(envelopePath)
	calls := 0
	client := mysqlBackupClient{query: func(string) (string, error) { calls++; return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { calls++; return nil }}
	got, err := prepareRestoreRehearsalPlanSourceAt(t.Context(), base, "/must-not-read", environments, p.Operation, false, true, client)
	if err != nil || got.Binding != p.Binding || got.Request.AttemptID != intent.Request.AttemptID || calls != 0 {
		t.Fatal("joint original publication not recovered", err, calls)
	}
	after, _ := os.ReadFile(envelopePath)
	if string(before) != string(after) {
		t.Fatal("joint envelope recaptured")
	}
	refs, err := mysqlRestorePreparationReferencesAt(t.Context(), base, "")
	if err != nil || len(refs) != 0 {
		t.Fatal("published plan did not hand reference to normal guard", refs, err)
	}
	if err = os.Remove(filepath.Join(environments, p.Request.AttemptID+".sql")); err != nil {
		t.Fatal(err)
	}
	if _, err = prepareRestoreRehearsalPlanSourceAt(t.Context(), base, "/must-not-read", environments, p.Operation, false, true, client); err == nil || calls != 0 {
		t.Fatal("missing original dependency SQL recaptured", err, calls)
	}
}

func TestMySQLRestorePreparationFailedReadyStillReconciles(t *testing.T) {
	base, _, p := preparationFixture(t)
	job := mysqlJob{Operation: p.Operation, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: "original capture failure"}}
	before, _ := json.Marshal(job)
	needed, err := failedRestorePreparationNeedsReconcileAt(base, job)
	if err != nil || !needed {
		t.Fatal("terminal capture skipped independent fence", needed, err)
	}
	if err = closeUnstartedRestorePreparationAt(base, p.Operation); err != nil {
		t.Fatal(err)
	}
	needed, err = failedRestorePreparationNeedsReconcileAt(base, job)
	if err != nil || needed {
		t.Fatal("fenced closure repeated", needed, err)
	}
	after, _ := json.Marshal(job)
	if string(before) != string(after) {
		t.Fatal("original failure rewritten")
	}
	legacy := job
	legacy.Operation.JobID = core.ID()
	needed, err = failedRestorePreparationNeedsReconcileAt(base, legacy)
	if err != nil || needed {
		t.Fatal("legacy failed-ready result changed", needed, err)
	}
	job.Result.State = "running"
	needed, err = failedRestorePreparationNeedsReconcileAt(base, job)
	if err != nil || !needed {
		t.Fatal("running dispatch bypassed original fence", needed, err)
	}
}
