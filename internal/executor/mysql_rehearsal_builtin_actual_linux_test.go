//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type builtinNativeProbe struct {
	Name   string `json:"name"`
	Query  string `json:"query"`
	Result string `json:"result"`
	Error  string `json:"error"`
}
type builtinNativeExport struct {
	ArchiveRoot      string                         `json:"archive_root,omitempty"`
	Probes           []builtinNativeProbe           `json:"probes,omitempty"`
	Request          mysqlRehearsalRequest          `json:"request"`
	Context          mysqlRehearsalPrivilegeContext `json:"context"`
	Image            mysqlRehearsalValidation       `json:"image"`
	Query            string                         `json:"query"`
	Result           string                         `json:"result"`
	Denied           string                         `json:"denied,omitempty"`
	SourceRequest    mysqlRehearsalRequest          `json:"source_request"`
	SourceRecord     mysqlRehearsalRecord           `json:"source_record"`
	SourceBudget     string                         `json:"source_budget"`
	ExternalDatabase string                         `json:"external_database"`
}

func builtinNativeStop(t *testing.T, registry string, in mysqlRehearsalRequest, item map[string]any, persist func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if e := stopMySQLRehearsalAt(ctx, registry, in); e != nil {
		item["cleanup_error"] = e.Error()
		persist()
		t.Error(e)
		return
	}
	cl, e := cleanupMySQLRehearsalAt(ctx, registry, in, nil)
	item["cleanup_phase"] = cl.Phase
	if e != nil {
		item["cleanup_error"] = e.Error()
		t.Error(e)
	} else {
		item["cleanup_error"] = ""
	}
	persist()
}
func builtinNativeBudget(t *testing.T, ctx context.Context, p mysqlRehearsalPlan) string {
	t.Helper()
	b, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", p.Unit, "--property=MainPID,ControlGroup,CPUQuotaPerSecUSec,MemoryHigh,MemoryMax,MemorySwapMax,TasksMax,PrivateNetwork,DynamicUser,NoNewPrivileges").Output()
	if e != nil || !strings.Contains(string(b), "CPUQuotaPerSecUSec=1s\n") || !strings.Contains(string(b), "MemoryMax=402653184\n") || !strings.Contains(string(b), "MemorySwapMax=0\n") || !strings.Contains(string(b), "PrivateNetwork=yes\n") {
		t.Fatal("native budget", e)
	}
	return string(b)
}

func TestMySQLRehearsalBuiltinActualPrivateArchives(t *testing.T) {
	if os.Getenv("PANEL_M426_BUILTIN_ARCHIVES") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 builtin/mandatory private archive acceptance required")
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
		t.Fatal("unbound original seed identity", e)
	}
	base := q + "/m426-builtin-archives-v2"
	if e = os.Mkdir(base, 0700); e != nil {
		t.Fatal("do not repeat producer", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	report := map[string]any{"format": 1, "passed": false, "normal_dispatch_uses_new_context": false, "source_installed": false, "new_product_jobs": 0, "new_registered_archives": 0, "sources": []map[string]any{}, "targets": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	for _, seed := range original.Cases {
		t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			label := strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			versionbase := base + "/" + label
			if e = os.Mkdir(versionbase, 0700); e != nil {
				t.Fatal(e)
			}
			sourceRegistry := versionbase + "/source-rehearsals"
			targetRegistry := versionbase + "/target-rehearsals"
			archives := versionbase + "/archives"
			for _, dir := range []string{sourceRegistry, targetRegistry, archives} {
				if e = os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			logical := seed.Server
			logical.ID = core.ID()
			logical.Name = "M426 private source " + seed.Server.ReleaseID
			db := core.Database{ID: core.ID(), ServerID: logical.ID, Name: "m426_root_" + strings.ReplaceAll(strings.TrimPrefix(seed.Server.ReleaseID, "mysql-"), ".", "_"), Status: "running", CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			ext := db.Name + "_ext"
			reader := core.DatabaseBackupDefiner{User: "m426_reader_" + sourceIn.AttemptID[:8], Host: "localhost"}
			leaf := core.DatabaseBackupDefiner{User: "m426_leaf_" + sourceIn.AttemptID[:8], Host: "%"}
			parent := core.DatabaseBackupDefiner{User: "m426_parent_" + sourceIn.AttemptID[:8], Host: "%"}
			item := map[string]any{"source_request": sourceIn, "logical_server": logical, "database": db, "external_database": ext, "reader": reader, "leaf": leaf, "parent": parent, "source_archive_not_imported": true, "passed": false}
			report["sources"] = append(report["sources"].([]map[string]any), item)
			persist()
			if e = writeJSON(versionbase+"/claim.json", item); e != nil {
				t.Fatal(e)
			}
			exports := []builtinNativeExport{}
			retainedBase := q + "/m426-builtin-archives/" + label
			retainedRaw, re := os.ReadFile(retainedBase + "/root-export.json")
			wantRetained := map[string]string{"mysql-8.0.46": "2fb0f456b260fc7b4ad0dccd049759126d08d64627af10c0c7d33f8c7ab93f4d", "mysql-8.4.11": "be209f098b14bd06133fa307edba4b1efa15908cc273861c05d3a56444507686"}[seed.Server.ReleaseID]
			var retained builtinNativeExport
			if re != nil || core.Hash(string(retainedRaw)) != wantRetained || json.Unmarshal(retainedRaw, &retained) != nil {
				t.Fatal("retained original root archive changed", re)
			}
			retained.ArchiveRoot = retainedBase + "/archives"
			exports = append(exports, retained)
			item["retained_root_export_SHA256"] = wantRetained
			persist()
			func() {
				defer builtinNativeStop(t, sourceRegistry, sourceIn, item, persist)
				rec, e := prepareMySQLRehearsalAt(ctx, sourceRegistry, mysqlBackups, sourceIn)
				if e != nil {
					t.Error("prepare fresh networkless source", e)
					return
				}
				p, _ := planMySQLRehearsal(sourceIn)
				dir := filepath.Join(sourceRegistry, sourceIn.AttemptID)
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
				sql := "SET GLOBAL partial_revokes=1;CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;USE `" + db.Name + "`;CREATE TABLE base_rows(id INT PRIMARY KEY,label VARCHAR(40));CREATE TABLE change_log(id INT PRIMARY KEY,label VARCHAR(40));CREATE DEFINER='root'@'localhost' TRIGGER record_insert AFTER INSERT ON base_rows FOR EACH ROW INSERT INTO change_log VALUES(NEW.id,NEW.label);INSERT INTO base_rows VALUES(1,'café'),(2,'中😀');CREATE DEFINER='root'@'localhost' SQL SECURITY DEFINER VIEW root_view AS SELECT id,label FROM base_rows;CREATE DEFINER='root'@'localhost' FUNCTION root_read() RETURNS VARCHAR(255) READS SQL DATA SQL SECURITY DEFINER RETURN CONCAT((SELECT label FROM base_rows WHERE id=1),'|',CURRENT_USER());CREATE DEFINER='root'@'localhost' EVENT archive_event ON SCHEDULE EVERY 1 DAY ENABLE DO INSERT INTO change_log VALUES(99,'event');CREATE DATABASE `" + ext + "`;CREATE TABLE `" + ext + "`.real_table(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO `" + ext + "`.real_table VALUES(1,'real external');CREATE PROCEDURE `" + ext + "`.real_proc() SELECT 1;GRANT SELECT ON `" + ext + "`.* TO 'root'@'localhost';GRANT SELECT(id),UPDATE(label) ON `" + ext + "`.real_table TO 'root'@'localhost' WITH GRANT OPTION;GRANT EXECUTE ON PROCEDURE `" + ext + "`.real_proc TO 'root'@'localhost';REVOKE INSERT ON `" + ext + "`.* FROM 'root'@'localhost';"
				if _, e = query(sql); e != nil {
					t.Error("owned source DDL/grants", e)
					return
				}
				for _, mode := range []string{"mandatory"} {
					if mode == "mandatory" {
						sql := "CREATE USER " + mysqlAccountNoBackslash(reader) + " ACCOUNT LOCK;CREATE ROLE " + mysqlAccountNoBackslash(leaf) + "," + mysqlAccountNoBackslash(parent) + ";GRANT SELECT,EXECUTE ON `" + db.Name + "`.* TO " + mysqlAccountNoBackslash(leaf) + ";GRANT " + mysqlAccountNoBackslash(leaf) + " TO " + mysqlAccountNoBackslash(parent) + " WITH ADMIN OPTION;GRANT PROXY ON 'root'@'localhost' TO " + mysqlAccountNoBackslash(reader) + " WITH GRANT OPTION;SET GLOBAL mandatory_roles=" + mysqlUTF8Literal(mysqlAccountNoBackslash(parent)) + ";SET GLOBAL activate_all_roles_on_login=1;USE `" + db.Name + "`;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " SQL SECURITY DEFINER VIEW mandatory_view AS SELECT id,label FROM base_rows;CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " FUNCTION mandatory_read() RETURNS VARCHAR(512) READS SQL DATA SQL SECURITY DEFINER RETURN CONCAT((SELECT label FROM base_rows WHERE id=1),'|',CURRENT_USER(),'|',CURRENT_ROLE());CREATE DEFINER=" + mysqlAccountNoBackslash(reader) + " PROCEDURE denied_write() SQL SECURITY DEFINER INSERT INTO base_rows VALUES(99,'forbidden');"
						if _, e = query(sql); e != nil {
							t.Error("owned mandatory/proxy DDL", e)
							return
						}
					}
					backup, e := backupMySQLSnapshotWithClientAt(archives, logical, db, core.DatabaseBackup{ID: core.ID(), ServerID: logical.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, client)
					if e != nil {
						t.Error("actual private source backup", e)
						return
					}
					in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: logical, Database: db, Backup: backup}
					profile, e := captureMySQLRehearsalPrivileges(in, query)
					if e != nil {
						t.Error("full source builtin context", e)
						return
					}
					in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, profile)
					if e != nil {
						t.Error(e)
						return
					}
					wantMode := "proxy_all_principals"
					if mode == "mandatory" {
						wantMode = "mandatory_roles_all_principals"
					}
					if profile.Graph.Mode != wantMode || len(profile.Graph.Nodes) != map[string]int{"root": 4, "mandatory": 7}[mode] {
						t.Error("source full inventory", profile.Graph.Mode, len(profile.Graph.Nodes))
						return
					}
					image, e := inspectMySQLRestoreImage(in, query, command)
					if e != nil {
						t.Error("source original image", e)
						return
					}
					item["current_mode"] = mode
					item["source_context"] = profile
					item["new_backup"] = backup
					persist()
					business := "USE `" + db.Name + "`;SELECT id,label FROM root_view ORDER BY id;SELECT root_read();SELECT COUNT(*) FROM change_log;SELECT STATUS FROM information_schema.EVENTS WHERE EVENT_SCHEMA=" + mysqlUTF8Literal(db.Name) + ";"
					denied := ""
					if mode == "mandatory" {
						business += "SELECT COUNT(*) FROM base_rows;"
						denied = "USE `" + db.Name + "`;CALL denied_write();"
					}
					result, e := query(business)
					if e != nil || !strings.Contains(result, "1\tcafé\n2\t中😀\ncafé|root@localhost\n2\nENABLED") {
						t.Error("source business", e, result)
						return
					}
					probes := []builtinNativeProbe{}
					if denied != "" {
						for _, probe := range []builtinNativeProbe{{Name: "implicit-mandatory-read", Query: "USE `" + db.Name + "`;SELECT mandatory_read();"}, {Name: "implicit-mandatory-view", Query: "USE `" + db.Name + "`;SELECT COUNT(*) FROM mandatory_view;"}, {Name: "implicit-mandatory-denied-write", Query: denied}, {Name: "explicit-current-role", Query: "SELECT @@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles,CURRENT_ROLE();"}} {
							got, err := query(probe.Query)
							probe.Result = got
							if err != nil {
								probe.Error = err.Error()
							}
							probes = append(probes, probe)
						}
						item["source_probes"] = probes
						persist()
						if probes[0].Error != "隔离演练私有 SQL 核对失败 (MySQL 1370)" {
							t.Error("original implicit-mandatory rejection was not reproduced", probes)
							return
						}
						if probes[2].Error == "" {
							t.Error("source unexpectedly accepted forbidden write")
							return
						}
					}
					x := builtinNativeExport{ArchiveRoot: archives, Probes: probes, Request: in, Context: profile, Image: image, Query: business, Result: result, Denied: denied, SourceRequest: sourceIn, SourceRecord: rec, SourceBudget: item["source_budget"].(string), ExternalDatabase: ext}
					if e = writeJSON(versionbase+"/"+mode+"-export.json", x); e != nil {
						t.Error(e)
						return
					}
					exports = append(exports, x)
				}
				item["exports_completed"] = len(exports)
				item["passed"] = true
				persist()
			}()
			if len(exports) != 2 || item["cleanup_phase"] != "completed" {
				t.Fatal("source export/cleanup incomplete; no second instance started")
			}
			for index, x := range exports {
				mode := []string{"root", "mandatory"}[index]
				t.Run(mode, func(t *testing.T) {
					in := x.Request
					p, _ := planMySQLRehearsal(in)
					dir := filepath.Join(targetRegistry, in.AttemptID)
					target := map[string]any{"request": in, "mode": mode, "source_graph_SHA256": x.Context.GraphSHA256, "passed": false}
					report["targets"] = append(report["targets"].([]map[string]any), target)
					persist()
					defer builtinNativeStop(t, targetRegistry, in, target, persist)
					rec, e := importMySQLRehearsalWithPrivilegesAt(ctx, targetRegistry, x.ArchiveRoot, in, x.Context)
					target["record"] = rec
					if e != nil {
						target["import_error"] = e.Error()
					}
					persist()
					if e != nil || rec.Phase != "validated" || rec.Validation == nil {
						t.Fatal("integrated builtin archive import", e)
					}
					target["native_budget"] = builtinNativeBudget(t, ctx, p)
					query := func(sql string) (string, error) {
						return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
					}
					if *rec.Validation != x.Image {
						t.Fatal("source/target full image differs", *rec.Validation, x.Image)
					}
					actual, e := query(x.Query)
					if e != nil || actual != x.Result {
						t.Fatal("root/mandatory context execution differs", e, actual, x.Result)
					}
					for _, probe := range x.Probes {
						// CURRENT_ROLE for the controlling administrator is intentionally
						// independent; only definer executions compare to source.
						if probe.Name == "explicit-current-role" {
							continue
						}
						got, err := query(probe.Query)
						message := ""
						if err != nil {
							message = err.Error()
						}
						if got != probe.Result || message != probe.Error {
							t.Fatal("source diagnostic behavior changed", probe.Name, got, message, probe)
						}
					}
					target["source_probes"] = x.Probes
					target["implicit_mandatory_positive_claimed"] = false

					if n, e := query("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=" + mysqlUTF8Literal(x.ExternalDatabase) + ";"); e != nil || n != "0" {
						t.Fatal("dummy external objects created", n, e)
					}
					app, e := readMySQLRehearsalPrivilegeApplication(dir, in, x.Context, rec)
					if e != nil || app.Before != "applied" || app.After != "applied" {
						t.Fatal(e)
					}
					target["application"] = app
					target["actual_business"] = actual
					target["full_image_matches"] = true
					target["external_objects_absent_no_dummy"] = true
					target["original_context_not_replaced"] = true
					oldRecord, _ := os.ReadFile(dir + "/record.json")
					oldApp, _ := os.ReadFile(dir + "/privilege-application.json")
					again, e := importMySQLRehearsalWithPrivilegesAt(ctx, targetRegistry, x.ArchiveRoot, in, x.Context)
					newRecord, _ := os.ReadFile(dir + "/record.json")
					newApp, _ := os.ReadFile(dir + "/privilege-application.json")
					if e != nil || again.PID != rec.PID || again.InvocationID != rec.InvocationID || string(oldRecord) != string(newRecord) || string(oldApp) != string(newApp) {
						t.Fatal("original target replayed", e)
					}
					target["same_original_instance_on_reobserve"] = true
					target["passed"] = true
					persist()
				})
			}
		})
	}
	if !t.Failed() {
		report["passed"] = true
	}
	persist()
}
