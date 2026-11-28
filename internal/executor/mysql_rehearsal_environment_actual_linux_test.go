//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMySQLCrossSchemaEnvironmentActualArchiveAndReplacement(t *testing.T) {
	if os.Getenv("PANEL_M428_ENVIRONMENT") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 cross-schema acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile(q + "/m421-controller.json")
	if err != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original seed identity", err)
	}
	base := q + "/m428-environment-v2"
	if err = os.Mkdir(base, 0700); err != nil {
		t.Fatal("do not repeat original producer", err)
	}
	report := map[string]any{"format": 1, "passed": false, "source_installed": false, "normal_default_Format2": true, "normal_Core_jobs": false, "sources": []map[string]any{}, "targets": []map[string]any{}}
	persist := func() {
		if err := writeJSON(base+"/result.json", report); err != nil {
			t.Error(err)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			if err := os.Mkdir(vb, 0700); err != nil {
				t.Fatal(err)
			}
			sr, tr, archives, environments := vb+"/source", vb+"/target", vb+"/archives", vb+"/environments"
			for _, dir := range []string{sr, tr, archives, environments} {
				if err = os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			s := seed.Server
			s.ID = core.ID()
			s.Name = "M428 private dependency source"
			label := strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_")
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m428_main_" + label, Status: "running", CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			external, early := "z_m428`依赖_"+label, "a_m428_reverse_"+label
			quote := func(v string) string { return "`" + strings.ReplaceAll(v, "`", "``") + "`" }
			main, ext, rev := quote(db.Name), quote(external), quote(early)
			reader := core.DatabaseBackupDefiner{User: "m428_reader_" + sourceIn.AttemptID[:8], Host: "localhost"}
			source := map[string]any{"request": sourceIn, "logical_server": s, "database": db, "external": external, "early": early, "passed": false}
			report["sources"] = append(report["sources"].([]map[string]any), source)
			persist()
			if err = writeJSON(vb+"/claim.json", source); err != nil {
				t.Fatal(err)
			}
			var exported *builtinNativeExport
			func() {
				defer builtinNativeStop(t, sr, sourceIn, source, persist)
				rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				p, _ := planMySQLRehearsal(sourceIn)
				dir := filepath.Join(sr, sourceIn.AttemptID)
				source["record"] = rec
				source["budget"] = builtinNativeBudget(t, ctx, p)
				persist()
				query := func(sql string) (string, error) {
					return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
				}
				command := func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
				}
				client := mysqlBackupClient{query: query, command: command}
				sql := "CREATE DATABASE " + main + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + ext + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE DATABASE " + rev + " CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE USER " + mysqlAccountNoBackslash(reader) + " ACCOUNT LOCK;GRANT SELECT,EXECUTE ON " + main + ".* TO " + mysqlAccountNoBackslash(reader) + ";GRANT SELECT,EXECUTE ON " + ext + ".* TO " + mysqlAccountNoBackslash(reader) + ";CREATE TABLE " + ext + ".catalog(id INT,kind INT,label VARCHAR(40),PRIMARY KEY(id,kind));INSERT INTO " + ext + ".catalog VALUES(1,1,'café'),(2,1,'中😀');CREATE TABLE " + ext + ".change_log(id INT PRIMARY KEY);CREATE TABLE " + main + ".orders(id INT PRIMARY KEY,catalog_id INT,kind INT,label VARCHAR(40),CONSTRAINT catalog_fk FOREIGN KEY(catalog_id,kind) REFERENCES " + ext + ".catalog(id,kind));INSERT INTO " + main + ".orders VALUES(1,1,1,'old-café'),(2,2,1,'old-中😀'),(4,NULL,1,'nullable-child');CREATE TABLE " + ext + ".history(id INT PRIMARY KEY,order_id INT,CONSTRAINT reverse_fk FOREIGN KEY(order_id) REFERENCES " + main + ".orders(id));INSERT INTO " + ext + ".history VALUES(1,2);CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW " + main + ".catalog_view AS SELECT id,kind,label FROM " + ext + ".catalog;CREATE DEFINER='root'@'localhost' FUNCTION " + main + ".catalog_read() RETURNS VARCHAR(40) READS SQL DATA SQL SECURITY DEFINER RETURN (SELECT label FROM " + ext + ".catalog WHERE id=1 AND kind=1);CREATE DEFINER='root'@'localhost' TRIGGER " + main + ".order_log AFTER INSERT ON " + main + ".orders FOR EACH ROW INSERT INTO " + ext + ".change_log VALUES(NEW.id);CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW " + rev + ".reverse_view AS SELECT id,label FROM " + main + ".orders;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW " + ext + ".reverse_view AS SELECT id,label FROM " + main + ".orders;CREATE DEFINER='root'@'localhost' FUNCTION " + ext + ".old_read() RETURNS VARCHAR(40) READS SQL DATA SQL SECURITY DEFINER RETURN (SELECT label FROM " + main + ".orders WHERE id=1);"
				if _, e = query(sql); e != nil {
					source["error"] = e.Error()
					persist()
					t.Error("owned source setup", e)
					return
				}
				backup, e := backupMySQLSnapshotWithClientAt(archives, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, client)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: s, Database: db, Backup: backup}
				image, e := inspectMySQLRestoreImage(in, query, command)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				business := "SELECT id,label FROM " + main + ".orders WHERE id<>99 ORDER BY id;SELECT label FROM " + main + ".catalog_view ORDER BY id;SELECT " + main + ".catalog_read();SELECT id,label FROM " + rev + ".reverse_view WHERE id<>99 ORDER BY id;SELECT " + ext + ".old_read();SELECT COUNT(*) FROM " + main + ".orders WHERE id=99;"
				original, e := query(business)
				if e != nil {
					t.Error(e)
					return
				}
				if _, e = query("INSERT INTO " + main + ".orders VALUES(99,1,1,'current-only');"); e != nil {
					t.Error(e)
					return
				}
				env, e := captureMySQLEnvironmentAt(ctx, environments, in, client)
				if e != nil {
					source["error"] = e.Error()
					source["environment_partial"] = env
					persist()
					t.Error("actual environment capture", e)
					return
				}
				if len(env.Schemas) != 3 || env.Basis != mysqlEnvironmentBasis {
					t.Error("full user inventory", env)
					return
				}
				var currentMainRows int64
				for _, schema := range env.Schemas {
					if schema.Image.Database == db.Name {
						currentMainRows = schema.Image.Rows
					}
				}
				if currentMainRows != image.Rows+1 {
					t.Error("historical/current image difference absent")
					return
				}
				c, e := captureMySQLRehearsalPrivileges(in, query)
				if e != nil {
					t.Error(e)
					return
				}
				c.Environment = &env
				c.Binding = mysqlRehearsalPrivilegeBinding(c)
				in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
				if e != nil {
					source["error"] = e.Error()
					persist()
					t.Error(e)
					return
				}
				x := builtinNativeExport{ArchiveRoot: archives, Request: in, Context: c, Image: image, Query: business, Result: original, SourceRequest: sourceIn, SourceRecord: rec, SourceBudget: source["budget"].(string), ExternalDatabase: external}
				if e = writeJSON(vb+"/export.json", x); e != nil {
					t.Error(e)
					return
				}
				exported = &x
				source["environment"] = env
				source["historical_image"] = image
				source["passed"] = true
				persist()
			}()
			if exported == nil || source["cleanup_phase"] != "completed" {
				t.Fatal("source export/cleanup incomplete; no target started")
			}
			x := *exported
			in := x.Request
			c := x.Context
			target := map[string]any{"request": in, "passed": false}
			report["targets"] = append(report["targets"].([]map[string]any), target)
			persist()
			defer builtinNativeStop(t, tr, in, target, persist)
			rec, e := importMySQLRehearsalEnvironmentAt(ctx, tr, archives, environments, in, &c, nil)
			target["record"] = rec
			if e != nil {
				target["error"] = e.Error()
			}
			persist()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Image {
				t.Fatal("bound cross-schema replacement", e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(tr, in.AttemptID)
			target["budget"] = builtinNativeBudget(t, ctx, p)
			query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
			got, e := query(x.Query)
			if e != nil || got != x.Result {
				t.Fatal("historical business through actual external schemas", e, got, x.Result)
			}
			target["actual_business"] = got
			target["historical_primary_and_current_dependencies_match"] = true
			beforeRecord, _ := os.ReadFile(dir + "/record.json")
			beforeApplication, _ := os.ReadFile(dir + "/privilege-application.json")
			again, e := importMySQLRehearsalEnvironmentAt(ctx, tr, archives, environments, in, &c, nil)
			if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID {
				t.Fatal("original validated observation", e)
			}
			afterRecord, _ := os.ReadFile(dir + "/record.json")
			afterApplication, _ := os.ReadFile(dir + "/privilege-application.json")
			if !reflect.DeepEqual(beforeRecord, afterRecord) || !reflect.DeepEqual(beforeApplication, afterApplication) {
				t.Fatal("validated observe rewrote original state")
			}
			names := []string{}
			for _, schema := range c.Environment.Schemas {
				names = append(names, schema.Image.Database)
			}
			if _, e = query("SET SESSION foreign_key_checks=0;UPDATE " + ext + ".history SET order_id=888 WHERE id=1;"); e != nil {
				t.Fatal(e)
			}
			if e = verifyMySQLEnvironmentForeignKeys(names, query); e == nil {
				t.Fatal("orphan accepted after FK checks disabled")
			}
			target["orphan_error"] = e.Error()
			if _, e = query("SET SESSION foreign_key_checks=0;UPDATE " + ext + ".history SET order_id=2 WHERE id=1;"); e != nil {
				t.Fatal(e)
			}
			if e = verifyPrivateMySQLEnvironment(ctx, dir, p, *c.Environment, in.Database.Name); e != nil {
				t.Fatal("owned negative-probe restore", e)
			}
			target["application"], e = readMySQLRehearsalPrivilegeApplication(dir, in, c, rec)
			if e != nil {
				t.Fatal(e)
			}
			target["same_original_record_PID_no_reimport"] = true
			target["compound_nullable_FK_and_reverse_FK_checked"] = true
			target["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
