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
	"time"
)

func TestMySQLRehearsalDefinerIdentityEscapingAndClosedCopies(t *testing.T) {
	a := core.DatabaseBackupDefiner{User: "u'@`\\x", Host: "local'host"}
	if got := mysqlAccountNoBackslash(a); got != "'u''@`\\x'@'local''host'" {
		t.Fatal(got)
	}
	if got := mysqlUTF8Literal(a.User); strings.Contains(got, a.User) || !strings.Contains(got, "X'") {
		t.Fatal("SQL text entered literal", got)
	}
	if got := mysqlRehearsalGrantPattern("my_db%test"); got != "my\\_db\\%test" {
		t.Fatal("wildcard scope widened", got)
	}
	rec := mysqlRehearsalRecord{Request: rehearsalTestRequest(), DefinerCopies: []core.DatabaseBackupDefiner{a}}
	if e := validateMySQLRehearsalDefinerCopies(t.Context(), "/unused", mysqlRehearsalPlan{}, rec); e == nil || !strings.Contains(e.Error(), "旧归档") {
		t.Fatal("unknown old archive gained inferred copy", e)
	}
	rec.Request.Backup.Provenance.StoredObjectsJSON, _ = core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1, Views: 1, Definers: []core.DatabaseBackupDefiner{{User: "bound", Host: "localhost"}}})
	if e := validateMySQLRehearsalDefinerCopies(t.Context(), "/unused", mysqlRehearsalPlan{}, rec); e == nil || !strings.Contains(e.Error(), "脱离") {
		t.Fatal("foreign identity accepted", e)
	}
}

func TestMySQLRehearsalActualDefinerGuardsAndRetainedArchives(t *testing.T) {
	if os.Getenv("PANEL_MYSQL_OBJECT_GUARDS") != "m400-owned-native-v1" {
		t.Skip("explicit own retained-archive verification required")
	}
	host, _ := os.Hostname()
	q := "/var/lib/panel-m333-qa"
	root := q + "/m400-retained-guards-v1"
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" {
		t.Fatal("unbound host")
	}
	if _, e := os.Lstat(root); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("old guard producer exists; no replay")
	}
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 600*time.Second)
	defer cancel()
	report := map[string]any{"started_at": core.Now(), "source_only": true, "retained_archives_only": true, "cases": []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(root+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report["finished_at"] = core.Now(); report["passed"] = !t.Failed(); persist() }()
	for _, release := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		if !t.Run(release, func(t *testing.T) {
			var previous struct {
				Request mysqlRehearsalRequest `json:"request"`
				Passed  bool                  `json:"positive_check_passed"`
			}
			raw, e := os.ReadFile(q + "/m400-object-positive-v1/" + release + "-result.json")
			if e != nil || json.Unmarshal(raw, &previous) != nil || !previous.Passed {
				t.Fatal("original positive archive proof missing", e)
			}
			original := previous.Request
			in := original
			in.JobID, in.AttemptID = core.ID(), core.ID()
			base := root + "/" + release
			if e = os.Mkdir(base, 0700); e != nil {
				t.Fatal(e)
			}
			item := map[string]any{"request": in}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			rec, e := importMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in)
			if e != nil {
				t.Fatal(e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(base, in.AttemptID)
			defer func() {
				clean, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				if e := stopMySQLRehearsalAt(clean, base, in); e != nil {
					t.Error(e)
					return
				}
				c, e := cleanupMySQLRehearsalAt(clean, base, in, nil)
				item["cleanup_phase"] = c.Phase
				persist()
				if e != nil {
					t.Error(e)
				}
			}()
			if rec.Phase != "validated" || rec.Validation == nil || len(rec.DefinerCopies) != 1 {
				t.Fatal("retained complex archive not validated")
			}
			item["validation"] = rec.Validation
			query := func(sql string) string {
				t.Helper()
				v, e := mysqlRehearsalQuery(ctx, dir, p, true, sql)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			a := rec.DefinerCopies[0]
			account := mysqlAccountNoBackslash(a)
			role := "'m400_private_role'@'localhost'"
			query("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';CREATE ROLE " + role + ";GRANT RELOAD ON *.* TO " + role + ";GRANT " + role + " TO " + account + ";SET DEFAULT ROLE " + role + " TO " + account + ";\n")
			if e = validateMySQLRehearsalDefinerCopies(ctx, dir, p, rec); e == nil {
				t.Fatal("role-based global privilege accepted")
			}
			query("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';REVOKE " + role + " FROM " + account + ";DROP ROLE " + role + ";\n")
			if e = validateMySQLRehearsalDefinerCopies(ctx, dir, p, rec); e != nil {
				t.Fatal("original profile not restored", e)
			}
			item["role_privilege_change_rejected"] = true
			other := strings.Replace(in.Database.Name, "_", "X", 1)
			if other == in.Database.Name {
				t.Fatal("fixture has no wildcard-sensitive boundary")
			}
			query("CREATE DATABASE `" + other + "`;CREATE TABLE `" + other + "`.scope_probe(id INT PRIMARY KEY);INSERT INTO `" + other + "`.scope_probe VALUES(1);CREATE DEFINER=" + account + " SQL SECURITY DEFINER VIEW `" + in.Database.Name + "`.scope_view AS SELECT id FROM `" + other + "`.scope_probe;\n")
			if _, e = mysqlRehearsalQuery(ctx, dir, p, true, "SELECT * FROM `"+in.Database.Name+"`.scope_view;\n"); e == nil {
				t.Fatal("escaped database grant reached another schema")
			}
			if _, e = validateMySQLRehearsal(ctx, dir, p, in); e == nil {
				t.Fatal("changed object count passed archived inventory")
			}
			query("DROP VIEW `" + in.Database.Name + "`.scope_view;DROP DATABASE `" + other + "`;\n")
			if _, e = importMySQLRehearsalAt(ctx, base, q+"/m400-object-positive-v1/"+release+"/backups", in); e != nil {
				t.Fatal("original object image not restored after scope probe", e)
			}
			item["database_pattern_did_not_widen_scope"] = true
			item["changed_object_count_rejected"] = true
			// Restore preflight acts on an owned fresh sentinel database with the exact
			// prior random QA name. The old source definer has already been dropped.
			s, db := in.Server, in.Database
			created := false
			owner := core.ID()
			source := func(sql string) string {
				t.Helper()
				v, e := mysqlQuery(ctx, s, sql)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			if source("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+db.Name+"';\n") != "0" {
				t.Fatal("sentinel target already exists")
			}
			if source("SELECT COUNT(*) FROM mysql.user WHERE "+mysqlDefinerWhere(a)+";\n") != "0" {
				t.Fatal("original source account not absent")
			}
			if e = writeJSON(base+"/target-sentinel-claim.json", map[string]any{"database": db, "owner": owner, "phase": "before_create"}); e != nil {
				t.Fatal(e)
			}
			defer func() {
				if created {
					clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					_, e := mysqlQuery(clean, s, "DROP DATABASE `"+db.Name+"`;\n")
					item["sentinel_target_dropped"] = e == nil
					persist()
					if e != nil {
						t.Error(e)
					}
				}
			}()
			source("CREATE DATABASE `" + db.Name + "`;\n")
			created = true
			source("CREATE TABLE `" + db.Name + "`.sentinel(token CHAR(32) PRIMARY KEY);INSERT INTO `" + db.Name + "`.sentinel VALUES('" + owner + "');\n")
			err := restoreMySQLAt(ctx, q+"/m400-object-positive-v1/"+release+"/backups", s, db, in.Backup)
			if err == nil || !strings.Contains(err.Error(), "缺少") {
				t.Fatal("missing target account was not rejected", err)
			}
			if source("SELECT token FROM `"+db.Name+"`.sentinel;\n") != owner {
				t.Fatal("preflight allowed destructive overwrite")
			}
			item["missing_target_definer_rejected_before_DROP"] = true
			persist()
		}) {
			break
		}
	}
	if t.Failed() {
		return
	}
	t.Run("legacy_unknown_inventory", func(t *testing.T) {
		var old struct {
			Cases  []actualMySQLBackupCase `json:"cases"`
			Passed bool                    `json:"passed"`
		}
		raw, e := os.ReadFile(q + "/m395-real-backups-v1/actual-result.json")
		if e != nil || json.Unmarshal(raw, &old) != nil || !old.Passed {
			t.Fatal(e)
		}
		var sources []struct {
			Server core.DatabaseServer `json:"server"`
		}
		raw, e = os.ReadFile(q + "/m395-actual-sources.private.json")
		if e != nil || json.Unmarshal(raw, &sources) != nil {
			t.Fatal(e)
		}
		var in mysqlRehearsalRequest
		for _, c := range old.Cases {
			if c.ReleaseID == "mysql-8.4.11" && c.Mode == core.MySQLSnapshotReadLock {
				in.Database, in.Backup = c.Database, c.Backup
				for _, s := range sources {
					if s.Server.ID == c.Backup.ServerID {
						in.Server = s.Server
					}
				}
			}
		}
		in.JobID, in.AttemptID = core.ID(), core.ID()
		base := root + "/legacy-unknown"
		if e = os.Mkdir(base, 0700); e != nil {
			t.Fatal(e)
		}
		if in.Backup.Provenance == nil || in.Backup.Provenance.StoredObjectsJSON != "" {
			t.Fatal("original old inventory changed")
		}
		rec, e := importMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
		if e != nil || rec.Phase != "validated" || len(rec.DefinerCopies) != 0 {
			t.Fatal("old table-only archive lost compatibility", e)
		}
		if e = stopMySQLRehearsalAt(ctx, base, in); e != nil {
			t.Fatal(e)
		}
		c, e := cleanupMySQLRehearsalAt(ctx, base, in, nil)
		if e != nil || c.Phase != "completed" {
			t.Fatal(e)
		}
		report["old_table_archive_unknown_inventory_preserved"] = map[string]any{"request": in, "rows": rec.Validation.Rows, "cleanup_phase": c.Phase}
		persist()
	})
	t.Run("old_nonroot_objects_remain_unknown", func(t *testing.T) {
		var old struct {
			Request mysqlRehearsalRequest `json:"request"`
			Passed  bool                  `json:"negative_check_passed"`
		}
		raw, e := os.ReadFile(q + "/m400-object-discovery-v1-result.json")
		if e != nil || json.Unmarshal(raw, &old) != nil || !old.Passed {
			t.Fatal(e)
		}
		in := old.Request
		in.JobID, in.AttemptID = core.ID(), core.ID()
		base := root + "/legacy-objects"
		if e = os.Mkdir(base, 0700); e != nil {
			t.Fatal(e)
		}
		rec, runErr := importMySQLRehearsalAt(ctx, base, q+"/m400-object-discovery-v1/backups", in)
		if rec.StateIdentity != nil {
			defer func() {
				clean, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				if e := stopMySQLRehearsalAt(clean, base, in); e != nil {
					t.Error(e)
					return
				}
				c, e := cleanupMySQLRehearsalAt(clean, base, in, nil)
				report["old_nonroot_inventory_cleanup"] = c.Phase
				persist()
				if e != nil {
					t.Error(e)
				}
			}()
		}
		if runErr == nil || rec.Phase == "validated" || len(rec.DefinerCopies) > 0 {
			t.Fatal("unknown historical definers inferred from current state", runErr)
		}
		report["old_nonroot_inventory_not_invented"] = map[string]any{"request": in, "error": runErr.Error(), "phase": rec.Phase}
		persist()
	})
}
