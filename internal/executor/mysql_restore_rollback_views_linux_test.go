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

func rollbackViewRow(schema, name, definition string) string {
	raw, _ := json.Marshal([]string{schema, name, definition, "DEFINER", "NONE"})
	return string(raw)
}

func TestMySQLRollbackViewRowsOnlySealedConstantPlaceholders(t *testing.T) {
	v := mysqlWholeRestoreViews{Original: []mysqlRestoreViewColumns{{Name: "local_view", Columns: []string{"old_id"}}}, Selected: []mysqlRestoreViewColumns{{Name: "local_view", Columns: []string{"id", "label"}}, {Name: "第二视图", Columns: []string{"列`名"}}}}
	selected := rollbackViewRow("target", "local_view", "select 1 AS `id`,1 AS `label`")
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"no-refs", "", true},
		{"M459-selected-placeholder", selected, true},
		{"original-placeholder-mid-rollback", rollbackViewRow("target", "local_view", "select 1 AS `old_id`"), true},
		{"complete-multiple", selected + "\n" + rollbackViewRow("target", "第二视图", "select 1 AS `列``名`"), true},
		{"external-schema", rollbackViewRow("outside", "local_view", "select 1 AS `id`,1 AS `label`"), false},
		{"unknown-name", rollbackViewRow("target", "unsealed", "select 1 AS `id`,1 AS `label`"), false},
		{"actual-table-query", rollbackViewRow("target", "local_view", "select `id`,`label` from `target`.`t`"), false},
		{"expression", rollbackViewRow("target", "local_view", "select 1+0 AS `id`,1 AS `label`"), false},
		{"changed-columns", rollbackViewRow("target", "local_view", "select 1 AS `id`,1 AS `other`"), false},
		{"reordered-columns", rollbackViewRow("target", "local_view", "select 1 AS `label`,1 AS `id`"), false},
		{"duplicate-row", selected + "\n" + selected, false},
		{"unordered-row", rollbackViewRow("target", "第二视图", "select 1 AS `列``名`") + "\n" + selected, false},
		{"invoker", strings.Replace(selected, "DEFINER", "INVOKER", 1), false},
		{"check-option", strings.Replace(selected, "NONE", "LOCAL", 1), false},
		{"missing-definition", `["target","local_view",null,"DEFINER","NONE"]`, false},
		{"unknown-field", "[\"target\",\"local_view\",\"select 1 AS `id`\",\"DEFINER\",\"NONE\",true]", false},
		{"too-large", strings.Repeat(" ", mysqlRestoreViewMetadataBytes+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := checkMySQLRollbackViewRows(tc.raw, "target", v); (e == nil) != tc.ok {
				t.Fatal(e)
			}
		})
	}
}

// This is a new private filesystem/SQL-response fixture, not a rewrite or a
// restart of M459 or any real native candidate. Every modified original field
// is rebound coherently before the first scope is issued.
func rollbackViewFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, mysqlOverwriteJournal, *maintenanceProjectionModel) {
	t.Helper()
	fs, j, r := wholeViewCandidateFixture(t)
	a := fs.Data.Authority
	admin, e := readMySQLMaintenanceAdminAt(a.Guards, j.Operation.JobID)
	if e != nil {
		t.Fatal(e)
	}
	admin.Operation, admin.Phase, admin.Retirement = j.Operation, "ready", nil
	admin.IntentBinding = mysqlMaintenanceAdminIntentBinding(admin)
	sql, e := mysqlMaintenanceAdminCreationSQL(admin)
	if e != nil {
		t.Fatal(e)
	}
	admin.CreationSQLSHA = core.Hash(sql)
	admin.Binding = mysqlMaintenanceAdminBinding(admin)
	if !validMySQLMaintenanceAdminRecord(admin) {
		t.Fatal("new fixture administrator invalid")
	}
	g, e := readMySQLRestoreMaintenanceAt(a.Guards, j.Operation.JobID)
	if e != nil {
		t.Fatal(e)
	}
	g.Operation, g.Phase, g.Decision = j.Operation, "quiescent", nil
	g.Binding = mysqlMaintenanceBinding(g)
	for path, value := range map[string]any{
		filepath.Join(a.Guards, j.Operation.JobID+".administrator.json"):                             admin,
		filepath.Join(a.Guards, j.Operation.JobID+".maintenance.json"):                               g,
		filepath.Join(a.Config, j.Operation.Server.ID, "databases", j.Operation.Database.ID+".json"): *j.Operation.PreviousDatabase,
		filepath.Join(a.Backups, j.Operation.Server.ID, j.Operation.Backup.ID+".json"):               j.Operation.Backup,
	} {
		if e = writeJSON(path, value); e != nil {
			t.Fatal(e)
		}
	}
	j.Phase, j.Imported = "importing", mysqlFingerprint{}
	j.Restore.Data.AdministratorBinding, j.Restore.Data.MaintenanceBinding = admin.Binding, g.Binding
	j.Restore.Data.Forward, j.Restore.Data.Rollback, j.Restore.Data.Preservation = nil, nil, nil
	query := func(string) (string, error) { return "[\"local_view\",1,\"id\"]\n[\"local_view\",2,\"label\"]", nil }
	h, e := saveMySQLWholeCandidateViewsUsing(t.Context(), fs.Data.Plans, fs.Registry, j.Restore.Plan, r, j.Restore.Data.Before, query, query, func(context.Context) error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	j.Restore.Data.CandidateSHA = h
	if !validOverwriteJournal(j) {
		t.Fatal("new importing fixture invalid")
	}
	if e = writeJSON(filepath.Join(a.Overwrites, j.Operation.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	m := &maintenanceAdminModel{t: t, base: a.Guards, op: j.Operation, consent: admin.Consent, target: admin.Target, source: admin.Original, present: true, fullGrants: true, authSHA: admin.ReadyAuthSHA}
	m.source.Accounts = append([]mysqlMaintenanceAccount{}, admin.Original.Accounts...)
	for i := range m.source.Accounts {
		m.source.Accounts[i].Locked = "Y"
	}
	m.source.Offline, m.source.Events = 1, "OFF"
	f := &maintenanceProjectionModel{admin: m, guard: g}
	return fs, j, f
}

func rollbackViewFileImage(t *testing.T, fs mysqlWholeRestoreLifecycleFS) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, dir := range []string{fs.Data.Authority.Overwrites, fs.Data.Plans, fs.Registry} {
		if e := filepath.WalkDir(dir, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() {
				raw, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				files[path] = core.Hash(string(raw))
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
	return files
}

func TestMySQLRollbackViewsBoundReadOnlyAndMonotonic(t *testing.T) {
	fs, j, _ := rollbackViewFixture(t)
	before := rollbackViewFileImage(t, fs)
	s, e := bindMySQLRollbackViewsAt(t.Context(), fs.Data, j)
	if e != nil || s == nil {
		t.Fatal("scope not bound", e)
	}
	_, _, a, e := s.attest(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	queries := 0
	q := func(_ context.Context, sql string) (string, error) {
		queries++
		if strings.HasPrefix(sql, "SELECT (SELECT COUNT(*) FROM information_schema.ROUTINES") {
			return "0", nil
		}
		if !strings.Contains(sql, "FROM information_schema.VIEWS WHERE BINARY DEFINER=") || strings.Contains(sql, "WHERE BINARY TABLE_SCHEMA=") {
			t.Fatal("did not inspect all own view references")
		}
		return rollbackViewRow(j.Operation.Database.Name, "local_view", "select 1 AS `id`,1 AS `label`"), nil
	}
	if e = s.dependencies(t.Context(), a, q); e != nil || queries != 2 {
		t.Fatal(e, queries)
	}
	if !reflect.DeepEqual(before, rollbackViewFileImage(t, fs)) {
		t.Fatal("read-only scope refreshed original evidence")
	}
	j.Phase = "rolling_back"
	if e = writeJSON(filepath.Join(fs.Data.Authority.Overwrites, j.Operation.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = s.attest(t.Context()); e != nil {
		t.Fatal("forward phase refused", e)
	}
	j.Phase = "importing"
	_ = writeJSON(filepath.Join(fs.Data.Authority.Overwrites, j.Operation.JobID+".json"), j)
	if _, _, _, e = s.attest(t.Context()); e == nil {
		t.Fatal("previous phase accepted after rolling_back")
	}
}

func TestMySQLRollbackViewsRejectChangedOriginalAuthority(t *testing.T) {
	for _, kind := range []string{"selected-sql", "safety-sql", "selected-metadata", "missing-candidate", "changed-candidate", "changed-before", "administrator", "guard", "later-manifest", "wrong-backup", "published-phase", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, _ := rollbackViewFixture(t)
			s, e := bindMySQLRollbackViewsAt(t.Context(), fs.Data, j)
			if e != nil {
				t.Fatal(e)
			}
			a := fs.Data.Authority
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "selected-sql", "safety-sql":
				b := j.Operation.Backup
				if kind == "safety-sql" {
					b = j.Backup
				}
				_ = os.WriteFile(filepath.Join(a.Backups, b.ServerID, b.ID+".sql"), []byte("changed archive"), 0600)
			case "selected-metadata":
				_ = os.Remove(filepath.Join(a.Backups, j.Operation.Server.ID, j.Operation.Backup.ID+".json"))
			case "missing-candidate":
				_ = os.Remove(filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json"))
			case "changed-candidate":
				_ = os.WriteFile(filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json"), []byte("{}"), 0600)
			case "changed-before":
				j.Restore.Data.Before.RowSum = core.Hash("other original rows")
				j.Before = mysqlWholeImageFingerprint(j.Restore.Data.Before)
			case "administrator":
				r, _ := readMySQLMaintenanceAdminAt(a.Guards, j.Operation.JobID)
				r.Phase = "creating"
				_ = writeJSON(filepath.Join(a.Guards, j.Operation.JobID+".administrator.json"), r)
			case "guard":
				g, _ := readMySQLRestoreMaintenanceAt(a.Guards, j.Operation.JobID)
				g.Phase = "releasing"
				_ = writeJSON(filepath.Join(a.Guards, j.Operation.JobID+".maintenance.json"), g)
			case "later-manifest":
				d := j.Operation.Database
				_ = writeJSON(filepath.Join(a.Config, j.Operation.Server.ID, "databases", d.ID+".json"), d)
			case "wrong-backup":
				j.Backup.SHA256 = core.Hash("different original backup")
			case "published-phase":
				j.Phase, j.Imported = "completed", mysqlWholeImageFingerprint(*j.Restore.Validation)
			case "cancelled":
				cancel()
			}
			_ = writeJSON(filepath.Join(a.Overwrites, j.Operation.JobID+".json"), j)
			if _, _, _, e := s.attest(ctx); e == nil {
				t.Fatal("changed authority accepted")
			}
		})
	}
}

func TestMySQLRollbackViewsLegacyAndPreparationStayStrict(t *testing.T) {
	for _, kind := range []string{"data1", "candidate1", "backup_ready"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, _ := wholeCandidateFixture(t)
			j.Phase, j.Imported = "importing", mysqlFingerprint{}
			if kind == "data1" {
				j.Restore.Data.Format, j.Restore.Data.CandidateSHA = 1, ""
			}
			if kind == "backup_ready" {
				j.Phase = "backup_ready"
			}
			old := rollbackViewFileImage(t, fs)
			if s, e := bindMySQLRollbackViewsAt(t.Context(), fs.Data, j); s != nil || e != nil {
				t.Fatal("old/preparation record received allowance", e)
			}
			if !reflect.DeepEqual(old, rollbackViewFileImage(t, fs)) {
				t.Fatal("legacy backfilled")
			}
		})
	}
}

func TestMySQLRollbackViewsCannotPrepareNewPlan(t *testing.T) {
	client := mysqlBackupClient{maintenance: &mysqlMaintenancePrivilegeProjection{phase: "quiescent", rollback: &mysqlRollbackViewScope{}}, query: func(string) (string, error) {
		t.Fatal("new metadata capture from recovery capability")
		return "", nil
	}, command: func(string, []string, io.Reader, io.Writer) error {
		t.Fatal("new import from recovery capability")
		return nil
	}}
	if _, e := prepareRestoreRehearsalPlanSourceAt(t.Context(), "", "", "", core.DatabaseOperation{}, false, true, client); e == nil || !strings.Contains(e.Error(), "回滚专用") {
		t.Fatal("rollback scope reached new plan preparation", e)
	}
}

func TestMySQLRollbackViewsProjectionScopeAndDefaultIsolation(t *testing.T) {
	for _, kind := range []string{"placeholder", "non-view-reference", "external-view", "mandatory-role", "guard-change-during-read", "default-rejects"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, f := rollbackViewFixture(t)
			placeholder := false
			rawQuery := func(sql string) (string, error) {
				if strings.HasPrefix(sql, "SELECT (SELECT COUNT(*) FROM information_schema.VIEWS") {
					if placeholder {
						return "1", nil // Default guard must still reject this reference.
					}
					return "0", nil
				}
				if strings.HasPrefix(sql, "SELECT (SELECT COUNT(*) FROM information_schema.ROUTINES") {
					if kind == "non-view-reference" {
						return "1", nil
					}
					return "0", nil
				}
				if strings.HasPrefix(sql, "SELECT JSON_ARRAY(TABLE_SCHEMA,TABLE_NAME,VIEW_DEFINITION") {
					schema := j.Operation.Database.Name
					if kind == "external-view" {
						schema = "outside"
					}
					if kind == "guard-change-during-read" {
						g := f.guard
						g.Phase = "releasing"
						_ = writeJSON(filepath.Join(f.admin.base, j.Operation.JobID+".maintenance.json"), g)
					}
					return rollbackViewRow(schema, "local_view", "select 1 AS `id`,1 AS `label`"), nil
				}
				return f.query(sql)
			}
			rawClient := mysqlBackupClient{query: rawQuery, command: func(string, []string, io.Reader, io.Writer) error {
				return errors.New("no data SQL authorized by this fixture")
			}}
			original, e := mysqlMaintenanceRestoreClientAt(t.Context(), f.admin.base, j.Operation, rawClient)
			if e != nil {
				t.Fatal("strict original client setup", e)
			}
			placeholder = true
			if original.maintenance.fence(t.Context()) == nil {
				t.Fatal("normal default stopped rejecting own view dependency")
			}
			before := rollbackViewFileImage(t, fs)
			if kind == "default-rejects" {
				if _, e = mysqlMaintenanceRestoreClientAt(t.Context(), f.admin.base, j.Operation, rawClient); e == nil {
					t.Fatal("ordinary constructor acquired implicit allowance")
				}
				return
			}
			if kind == "mandatory-role" {
				f.badRole = true
			}
			scoped, e := withMySQLRollbackViewsAt(t.Context(), fs.Data, j, original)
			if e != nil || scoped.maintenance == original.maintenance || original.maintenance.rollback != nil {
				t.Fatal("normal client modified in-place", e)
			}
			e = scoped.maintenance.fence(t.Context())
			if (e == nil) != (kind == "placeholder") {
				t.Fatal("scoped guard result", e)
			}
			if kind == "placeholder" {
				recovered, e := mysqlMaintenanceRestoreClientUsing(t.Context(), f.admin.base, j.Operation, rawClient, scoped.maintenance.rollback)
				if e != nil || recovered.maintenance.rollback == nil {
					t.Fatal("restart constructor fenced before original scope", e)
				}
				again, e := withMySQLRollbackViewsAt(t.Context(), fs.Data, j, scoped)
				if e != nil || again.maintenance.rollback != scoped.maintenance.rollback {
					t.Fatal("reentry reset monotonic phase observations", e)
				}
				if !reflect.DeepEqual(before, rollbackViewFileImage(t, fs)) {
					t.Fatal("fence wrote original evidence")
				}
			}
		})
	}
}
