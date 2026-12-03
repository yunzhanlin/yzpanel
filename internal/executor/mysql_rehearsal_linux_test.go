//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func rehearsalTestRequest() mysqlRehearsalRequest {
	p := &core.DatabaseBackupProvenance{Format: 1, Engine: "mysql", DatabaseName: "probe", ServerVersion: "8.0.46", Tool: "mysqldump", ToolVersion: "mysqldump Ver 8.0.46 for Linux", ToolReleaseID: "mysql-8.0.46", ToolSHA256: strings.Repeat("a", 64), CharacterSet: "latin1", Collation: "latin1_swedish_ci", SnapshotMode: core.MySQLSnapshotReadLock, RestoreScope: "same_database_exact_version", OverwritesCurrentData: true, StartedAt: "2026-10-29T00:00:00Z", CompletedAt: "2026-10-29T00:00:01Z"}
	s := core.DatabaseServer{ID: core.ID(), Name: "private", ReleaseID: "mysql-8.0.46", Port: 13306}
	d := core.Database{ID: core.ID(), ServerID: s.ID, Name: "probe"}
	return mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: s, Database: d, Backup: core.DatabaseBackup{ID: core.ID(), DatabaseID: d.ID, ServerID: s.ID, Version: "8.0.46", Bytes: 100, SHA256: strings.Repeat("b", 64), Provenance: p}}
}

func TestMySQLRehearsalClosedPlan(t *testing.T) {
	in := rehearsalTestRequest()
	p, e := planMySQLRehearsal(in)
	if e != nil {
		t.Fatal(e)
	}
	if len(p.Socket) >= 108 || !strings.Contains(strings.Join(p.Run, " "), "--skip-networking --mysqlx=OFF") || strings.Contains(strings.Join(p.Run, " "), "--user=root") {
		t.Fatal("unsafe server plan", p)
	}
	for _, want := range []string{"DynamicUser=yes", "MemoryMax=384M", "MemorySwapMax=0", "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "CapabilityBoundingSet=", "StateDirectoryMode=0700", "Restart=no", "TemporaryFileSystem=/run:ro,nosuid,nodev,noexec,size=1M"} {
		if !strings.Contains("\n"+strings.Join(p.Properties, "\n")+"\n", "\n"+want+"\n") {
			t.Fatal("missing sandbox", want)
		}
	}
	for name, change := range map[string]func(*mysqlRehearsalRequest){
		"unknown_release":       func(v *mysqlRehearsalRequest) { v.Server.ReleaseID = "mysql-9.9.9" },
		"attempt_path":          func(v *mysqlRehearsalRequest) { v.AttemptID = "../a" },
		"foreign_instance":      func(v *mysqlRehearsalRequest) { v.Backup.ServerID = core.ID() },
		"foreign_database":      func(v *mysqlRehearsalRequest) { v.Database.Name = "other" },
		"wrong_version":         func(v *mysqlRehearsalRequest) { v.Backup.Version = "8.4.11" },
		"unknown_legacy_source": func(v *mysqlRehearsalRequest) { v.Backup.Provenance = nil },
		"over_size":             func(v *mysqlRehearsalRequest) { v.Backup.Bytes = 4<<30 + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			v := in
			change(&v)
			if _, e := planMySQLRehearsal(v); e == nil {
				t.Fatal("unsafe request accepted")
			}
		})
	}
}

func TestMySQLRehearsalJournalAndCredentialIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux private record required")
	}
	base := privateFixtureDir(t)
	// Go's test runner shares the fixture root with descendants; explicitly
	// establish the same 0700 contract as the real executor's private parent.
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	in := rehearsalTestRequest()
	dir, e := mysqlRehearsalDirectory(filepath.Join(base, "records"), in.AttemptID)
	if e != nil {
		t.Fatal(e)
	}
	p, _ := planMySQLRehearsal(in)
	password := core.ID() + core.ID()
	cnf := "[client]\nprotocol=SOCKET\nuser=root\npassword=" + password + "\nsocket=" + p.Socket + "\n"
	if e = atomicWrite(filepath.Join(dir, "root.cnf"), []byte(cnf), 0600); e != nil {
		t.Fatal(e)
	}
	rec := mysqlRehearsalRecord{Format: 1, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: strings.Repeat("a", 64), CredentialSHA256: core.Hash(password), Phase: "starting", CreatedAt: core.Now(), UpdatedAt: core.Now()}
	if e = writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
		t.Fatal(e)
	}
	if _, e = readMySQLRehearsal(dir, in); e != nil {
		t.Fatal(e)
	}
	if got, e := readMySQLRehearsalPassword(dir, p); e != nil || got != password {
		t.Fatal("private credential", e)
	}
	changed := in
	changed.JobID = core.ID()
	if _, e = readMySQLRehearsal(dir, changed); e == nil {
		t.Fatal("attempt reused by another job")
	}
	for _, bad := range []string{cnf + "init-command=DROP DATABASE probe\n", strings.Replace(cnf, p.Socket, mysqlSocket(in.Server.ID), 1), strings.Replace(cnf, password, "bad", 1)} {
		if e = atomicWrite(filepath.Join(dir, "root.cnf"), []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = readMySQLRehearsalPassword(dir, p); e == nil {
			t.Fatal("changed client options accepted")
		}
	}
	if e = os.Remove(filepath.Join(dir, "root.cnf")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("record.json", filepath.Join(dir, "root.cnf")); e != nil {
		t.Fatal(e)
	}
	if _, e = readMySQLRehearsalPassword(dir, p); e == nil {
		t.Fatal("credential link accepted")
	}
	if _, e = mysqlRehearsalDirectory(filepath.Join(base, "x", "..", "records"), "not-an-id"); e == nil {
		t.Fatal("path accepted")
	}
}

// Explicit opt-in; consumes the already verified M395 SQL archives. No command
// here initializes, imports into, or drops a database in the original servers.
func TestMySQLRehearsalActualPrivateSession(t *testing.T) {
	base := os.Getenv("PANEL_MYSQL_REHEARSAL_QA_ROOT")
	if base == "" {
		t.Skip("explicit independent same-version Linux rehearsal required")
	}
	q := "/var/lib/panel-m333-qa"
	host, _ := os.Hostname()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || filepath.Dir(base) != q || !(strings.HasPrefix(filepath.Base(base), "m396-rehearsals-") || strings.HasPrefix(filepath.Base(base), "m397-rehearsals-")) {
		t.Fatal("unbound own QA host or record root")
	}
	var source struct {
		Cases  []actualMySQLBackupCase `json:"cases"`
		Passed bool                    `json:"passed"`
	}
	b, e := os.ReadFile(q + "/m395-real-backups-v1/actual-result.json")
	if e != nil || json.Unmarshal(b, &source) != nil || !source.Passed {
		t.Fatal("original archive evidence missing", e)
	}
	var servers []struct {
		Server core.DatabaseServer `json:"server"`
	}
	b, e = os.ReadFile(q + "/m395-actual-sources.private.json")
	if e != nil || json.Unmarshal(b, &servers) != nil || len(servers) != 2 {
		t.Fatal("original two server identities missing", e)
	}
	if _, e = os.Lstat(base); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("private evidence root already exists; don't repeat producer")
	}
	report := struct {
		StartedAt  string           `json:"started_at"`
		FinishedAt string           `json:"finished_at"`
		Cases      []map[string]any `json:"cases"`
		Passed     bool             `json:"passed"`
	}{StartedAt: core.Now(), Cases: []map[string]any{}}
	persist := func() {
		t.Helper()
		if e := writeJSON(base+"-result.json", report); e != nil {
			t.Fatal(e)
		}
	}
	persist()
	defer func() { report.FinishedAt = core.Now(); report.Passed = !t.Failed(); persist() }()
	for _, c := range source.Cases {
		if c.Mode != core.MySQLSnapshotReadLock {
			continue
		}
		t.Run(c.ReleaseID, func(t *testing.T) {
			var server core.DatabaseServer
			for _, v := range servers {
				if v.Server.ID == c.Backup.ServerID {
					server = v.Server
				}
			}
			in := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: server, Database: c.Database, Backup: c.Backup}
			p, e := planMySQLRehearsal(in)
			if e != nil {
				t.Fatal(e)
			}
			item := map[string]any{"request": in, "unit": p.Unit, "socket": p.Socket, "state_directory": p.State, "original_archive_reused": true, "original_SQL_changed": false}
			report.Cases = append(report.Cases, item)
			persist()
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				defer cancel()
				e := stopMySQLRehearsalAt(ctx, base, in)
				item["stop_error"] = nil
				if e != nil {
					item["stop_error"] = e.Error()
					t.Error(e)
				} else {
					refs, err := mysqlRehearsalReferencesAt(ctx, base, in.Server.ReleaseID)
					if err != nil || len(refs) != 0 {
						t.Error("explicitly stopped runtime reference did not drain", refs, err)
					} else {
						item["actual_runtime_reference_drained_after_stop"] = true
					}
					if err := CheckMySQLRehearsals(ctx); err != nil {
						t.Error("fixed update checker did not drain after original private service stopped", err)
					} else {
						item["fixed_update_checker_drained_after_stop"] = true
					}
				}
				persist()
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 210*time.Second)
			defer cancel()
			rec, e := prepareMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
			item["observed_record"] = rec
			persist()
			if e != nil {
				t.Fatal(e)
			}
			if rec.Phase != "ready" || rec.UID == 0 || rec.PID <= 1 {
				t.Fatal("not a private authenticated server")
			}
			refs, e := mysqlRehearsalReferencesAt(ctx, base, in.Server.ReleaseID)
			if e != nil || len(refs) != 1 || refs[0].ID != in.AttemptID || refs[0].State != "ready" {
				t.Fatal("live original runtime reference not retained", refs, e)
			}
			item["actual_runtime_reference_retained"] = true
			budget, e := mysqlRehearsalCgroupBudget(ctx, p)
			if e != nil {
				t.Fatal(e)
			}
			item["actual_kernel_budget"] = budget
			if empty, e := mysqlRehearsalCgroupEmpty(ctx, p); e != nil || empty {
				t.Fatal("live original cgroup incorrectly considered empty", e)
			}
			second := in
			second.JobID, second.AttemptID = core.ID(), core.ID()
			if _, e = prepareMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", second); e == nil {
				t.Fatal("second actual attempt started while original server was live")
			}
			secondPlan, _ := planMySQLRehearsal(second)
			if props, e := mysqlRehearsalProperties(ctx, secondPlan); e != nil || props["LoadState"] != "not-found" {
				t.Fatal("second systemd unit was submitted", props, e)
			}
			if _, e = os.Lstat(filepath.Join(base, second.AttemptID, "record.json")); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("second intent was published", e)
			}
			item["second_actual_attempt_rejected_before_unit_submission"] = true
			if e = CheckMySQLRehearsals(ctx); e == nil {
				t.Fatal("fixed update checker ignored actual unregistered private service")
			}
			item["fixed_update_checker_rejected_actual_unregistered_service"] = true
			again, e := prepareMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
			if e != nil || rec.PID != again.PID || rec.StartTime != again.StartTime || rec.InvocationID != again.InvocationID {
				t.Fatal("same attempt did not observe original generation", e)
			}
			item["same_attempt_observed_original_process"] = true
			changed := in
			changed.JobID = core.ID()
			if _, e = prepareMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", changed); e == nil {
				t.Fatal("foreign job reused attempt")
			}
			item["foreign_job_rejected"] = true
			if _, e = mysqlRehearsalQuery(ctx, filepath.Join(base, in.AttemptID), p, false, "SELECT 1;\n"); e == nil {
				t.Fatal("empty root credential still usable")
			}
			item["empty_password_rejected"] = true
			for _, name := range []string{"tcp", "tcp6"} {
				raw, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(rec.PID), "net", name))
				if e != nil {
					t.Fatal(e)
				}
				for _, line := range strings.Split(string(raw), "\n")[1:] {
					f := strings.Fields(line)
					if len(f) > 3 && f[3] == "0A" {
						t.Fatal("unexpected TCP listener", line)
					}
				}
			}
			item["no_TCP_listener"] = true
			dir := filepath.Join(base, in.AttemptID)
			if got, e := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT @@version,@@event_scheduler,@@local_infile,LOAD_FILE('/etc/passwd') IS NULL;\n"); e != nil || got != in.Backup.Version+"\tOFF\t0\t1" {
				t.Fatal("actual protected server flags", got, e)
			}
			security, e := mysqlRehearsalQuery(ctx, dir, p, true, "SELECT JSON_OBJECT('secure_file_priv',@@secure_file_priv,'sql_null',@@secure_file_priv IS NULL);\n")
			if e != nil {
				t.Fatal(e)
			}
			item["actual_file_priv_variable"] = json.RawMessage(security)
			if _, e = mysqlRehearsalQuery(ctx, dir, p, true, "SELECT 'private-probe' INTO OUTFILE '"+p.State+"/must-not-write.txt';\n"); e == nil || !strings.Contains(e.Error(), "1290") {
				t.Fatal("actual SQL file export was not rejected by secure_file_priv", e)
			}
			item["private_flags_verified"] = true
			item["actual_SQL_file_export_rejected_1290"] = true
			imported, e := importMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
			item["imported_record"] = imported
			persist()
			if e != nil {
				t.Fatal(e)
			}
			if imported.Phase != "validated" || imported.Validation == nil || imported.Validation.BaseTables != 4 || imported.Validation.NonTransactionalTables != 1 || imported.Validation.Rows != 3 || len(imported.Validation.DefinitionSHA256) != 64 {
				t.Fatal("real archive validation incomplete", imported.Validation)
			}
			query := func(sql string) string {
				t.Helper()
				v, e := mysqlRehearsalQuery(ctx, dir, p, true, sql)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			data := actualMySQLData(t, query, "`"+in.Database.Name+"`.")
			if got := data(); got != c.DataBefore {
				t.Fatal("real archive data changed during isolated import", got, c.DataBefore)
			}
			item["real_archive_data_verified"] = true
			again, e = importMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in)
			if e != nil || again.PID != imported.PID || again.Validation == nil || *again.Validation != *imported.Validation {
				t.Fatal("same completed import was not only verified", e)
			}
			item["completed_import_observed_without_replay"] = true
			if got, e := mysqlQuery(ctx, in.Server, "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+in.Database.Name+"';\n"); e != nil || got != "0" {
				t.Fatal("isolated schema appeared in original instance", got, e)
			}
			item["original_instance_schema_still_absent"] = true
			query("UPDATE `" + in.Database.Name + "`.txn SET label='changed-after-validation' WHERE id=1;\n")
			changedData := data()
			if _, e = importMySQLRehearsalAt(ctx, base, q+"/m395-real-backups-v1", in); e == nil {
				t.Fatal("changed validation image accepted")
			}
			if data() != changedData {
				t.Fatal("changed private data was automatically replaced")
			}
			item["changed_private_image_rejected_without_replay"] = true
			persist()
		})
	}
	if len(report.Cases) != 2 {
		t.Fatal("two exact versions not tested")
	}
}
