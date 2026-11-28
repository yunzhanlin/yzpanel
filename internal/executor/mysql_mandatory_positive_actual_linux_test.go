//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMySQLMandatoryDefaultActualSourceAndRehearsal(t *testing.T) {
	if os.Getenv("PANEL_M427_MANDATORY") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 mandatory default-role acceptance required")
	}
	const q = "/var/lib/panel-m410-qa"
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	var original struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &original) != nil || !original.Passed || len(original.Cases) != 2 {
		t.Fatal("original seed identity", e)
	}
	base := q + "/m427-mandatory-v1"
	if e = os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not repeat original producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "normal_dispatch_uses_component": false, "source_installed": false, "new_product_jobs": 0, "new_registered_archives": 0, "sources": []map[string]any{}, "targets": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	for _, seed := range original.Cases {
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			label := strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			vb := base + "/" + label
			if e := os.Mkdir(vb, 0700); e != nil {
				t.Fatal(e)
			}
			sr, tr, archives := vb+"/source-rehearsals", vb+"/target-rehearsals", vb+"/archives"
			for _, d := range []string{sr, tr, archives} {
				if e = os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			s := seed.Server
			s.ID = core.ID()
			s.Name = "M427 private mandatory source"
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m427_roles_" + strings.ReplaceAll(strings.TrimPrefix(seed.Server.ReleaseID, "mysql-"), ".", "_"), Status: "running", CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			reader := core.DatabaseBackupDefiner{User: "m427_reader_" + sourceIn.AttemptID[:8], Host: "localhost"}
			leaf := core.DatabaseBackupDefiner{User: "m427_leaf_" + sourceIn.AttemptID[:8], Host: "%"}
			parent := core.DatabaseBackupDefiner{User: "m427_parent_" + sourceIn.AttemptID[:8], Host: "%"}
			item := map[string]any{"source_request": sourceIn, "logical_server": s, "database": db, "reader": reader, "leaf": leaf, "parent": parent, "stages": []map[string]any{}, "passed": false}
			report["sources"] = append(report["sources"].([]map[string]any), item)
			persist()
			if e = writeJSON(vb+"/claim.json", item); e != nil {
				t.Fatal(e)
			}
			var exported *builtinNativeExport
			func() {
				defer builtinNativeStop(t, sr, sourceIn, item, persist)
				rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
				if e != nil {
					t.Error(e)
					return
				}
				p, _ := planMySQLRehearsal(sourceIn)
				dir := filepath.Join(sr, sourceIn.AttemptID)
				item["source_record"] = rec
				item["source_budget"] = builtinNativeBudget(t, ctx, p)
				persist()
				query := func(sql string) (string, error) {
					return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
				}
				command := func(tool string, args []string, in io.Reader, out io.Writer) error {
					return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
				}
				client := mysqlBackupClient{query: query, command: command}
				sql := "SET GLOBAL partial_revokes=1;CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;USE `" + db.Name + "`;CREATE TABLE base_rows(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO base_rows VALUES(1,'café'),(2,'中😀');CREATE USER " + mysqlAccountNoBackslash(reader) + " ACCOUNT LOCK;CREATE ROLE " + mysqlAccountNoBackslash(leaf) + "," + mysqlAccountNoBackslash(parent) + ";GRANT SELECT,EXECUTE ON `" + db.Name + "`.* TO " + mysqlAccountNoBackslash(leaf) + ";GRANT " + mysqlAccountNoBackslash(leaf) + " TO " + mysqlAccountNoBackslash(parent) + " WITH ADMIN OPTION;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " FUNCTION role_identity() RETURNS VARCHAR(512) SQL SECURITY DEFINER RETURN CONCAT(CURRENT_USER(),'|',CURRENT_ROLE());GRANT EXECUTE ON FUNCTION `" + db.Name + "`.role_identity TO " + mysqlAccountNoBackslash(reader) + ";CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW role_view AS SELECT id,label FROM base_rows;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " FUNCTION read_probe() RETURNS VARCHAR(512) READS SQL DATA SQL SECURITY DEFINER RETURN CONCAT((SELECT label FROM base_rows WHERE id=1),'|',CURRENT_USER(),'|',CURRENT_ROLE());CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " PROCEDURE denied_write() SQL SECURITY DEFINER INSERT INTO base_rows VALUES(99,'forbidden');SET GLOBAL activate_all_roles_on_login=1;"
				if _, e = query(sql); e != nil {
					t.Error("owned source setup", e)
					return
				}
				runStage := func(name, change string) map[string]any {
					stage := map[string]any{"name": name, "change": change}
					if change != "" {
						if _, e := query(change); e != nil {
							stage["change_error"] = e.Error()
							item["stages"] = append(item["stages"].([]map[string]any), stage)
							persist()
							return stage
						}
					}
					for _, probe := range []struct{ Name, SQL string }{{"modes", "SELECT @@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles,CURRENT_ROLE();"}, {"identity", "SELECT `" + db.Name + "`.role_identity();"}, {"read", "SELECT `" + db.Name + "`.read_probe();"}, {"view", "SELECT id,label FROM `" + db.Name + "`.role_view ORDER BY id;"}, {"write", "CALL `" + db.Name + "`.denied_write();"}, {"reader_rows", mysqlAuthorizationNodeSQL(reader, false)}, {"grants_using_parent", "SHOW GRANTS FOR " + mysqlAccountNoBackslash(reader) + " USING " + mysqlAccountNoBackslash(parent) + ";"}} {
						got, e := query(probe.SQL)
						stage[probe.Name] = got
						if e != nil {
							stage[probe.Name+"_error"] = e.Error()
						}
					}
					item["stages"] = append(item["stages"].([]map[string]any), stage)
					persist()
					return stage
				}
				direct := runStage("mandatory-leaf-no-default", "SET GLOBAL mandatory_roles="+mysqlUTF8Literal(mysqlAccountNoBackslash(leaf))+";")
				nested := runStage("mandatory-parent-no-default", "SET GLOBAL mandatory_roles="+mysqlUTF8Literal(mysqlAccountNoBackslash(parent))+";")
				flushed := runStage("mandatory-parent-after-flush", "FLUSH PRIVILEGES;")
				selected := runStage("mandatory-parent-as-default-without-direct-role-grant", "SET DEFAULT ROLE "+mysqlAccountNoBackslash(parent)+" TO "+mysqlAccountNoBackslash(reader)+";")
				item["no_default_direct_read_error"] = direct["read_error"]
				item["no_default_nested_read_error"] = nested["read_error"]
				item["after_flush_read_error"] = flushed["read_error"]
				if selected["change_error"] != nil || selected["read_error"] != nil || selected["view_error"] != nil || selected["view"] != "1\tcafé\n2\t中😀" || selected["write_error"] != "隔离演练私有 SQL 核对失败 (MySQL 1142)" {
					item["positive_default_not_established"] = true
					persist()
					t.Error("genuine implicit mandatory default positive not established", selected)
					return
				}
				if strings.Contains(selected["reader_rows"].(string), `["role",`) {
					t.Error("reader was directly granted role")
					return
				}
				backup, e := backupMySQLSnapshotWithClientAt(archives, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, client)
				if e != nil {
					t.Error(e)
					return
				}
				in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: s, Database: db, Backup: backup}
				c, e := captureMySQLRehearsalPrivileges(in, query)
				if e != nil {
					t.Error(e)
					return
				}
				in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
				if e != nil {
					t.Error(e)
					return
				}
				image, e := inspectMySQLRestoreImage(in, query, command)
				if e != nil {
					t.Error(e)
					return
				}
				business := "USE `" + db.Name + "`;SELECT role_identity();SELECT read_probe();SELECT id,label FROM role_view ORDER BY id;SELECT COUNT(*) FROM base_rows WHERE id=99;"
				result, e := query(business)
				if e != nil {
					t.Error(e)
					return
				}
				x := builtinNativeExport{ArchiveRoot: archives, Request: in, Context: c, Image: image, Query: business, Result: result, Denied: "CALL `" + db.Name + "`.denied_write();", SourceRequest: sourceIn, SourceRecord: rec, SourceBudget: item["source_budget"].(string)}
				if e = writeJSON(vb+"/positive-export.json", x); e != nil {
					t.Error(e)
					return
				}
				exported = &x
				item["positive_export_backup"] = backup
				item["passed"] = true
				persist()
			}()
			if exported == nil || item["cleanup_phase"] != "completed" {
				t.Fatal("source positive/cleanup not complete; no target started")
			}
			x := *exported
			in := x.Request
			target := map[string]any{"request": in, "source_context_binding": x.Context.Binding, "passed": false}
			report["targets"] = append(report["targets"].([]map[string]any), target)
			persist()
			defer builtinNativeStop(t, tr, in, target, persist)
			rec, e := importMySQLRehearsalWithPrivilegesAt(ctx, tr, archives, in, x.Context)
			target["record"] = rec
			if e != nil {
				target["import_error"] = e.Error()
			}
			persist()
			if e != nil || rec.Phase != "validated" || rec.Validation == nil || *rec.Validation != x.Image {
				t.Fatal("actual positive private import", e)
			}
			p, _ := planMySQLRehearsal(in)
			dir := filepath.Join(tr, in.AttemptID)
			target["native_budget"] = builtinNativeBudget(t, ctx, p)
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			got, e := query(x.Query)
			if e != nil || got != x.Result {
				t.Fatal("mandatory default execution differs", e, got, x.Result)
			}
			if _, e = query(x.Denied); e == nil || !strings.Contains(e.Error(), "MySQL 1142") {
				t.Fatal("write not denied by original role", e)
			}
			app, e := readMySQLRehearsalPrivilegeApplication(dir, in, x.Context, rec)
			if e != nil || app.Before != "applied" || app.After != "applied" {
				t.Fatal(e)
			}
			target["application"] = app
			target["actual_business"] = got
			target["implicit_mandatory_default_positive"] = true
			target["no_direct_reader_role_grant"] = true
			target["write_1142"] = true
			target["passed"] = true
			persist()
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
