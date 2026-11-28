//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// New scope only: actual external access drift while the dedicated client's
// rollback is being drained. This is not a repeat of v1's successful producer.
func runMySQLMaintenancePostDrainActual(t *testing.T, ctx context.Context, base string, op core.DatabaseOperation, r mysqlMaintenanceAdminRecord, decision mysqlMaintenanceDecision, bootstrap mysqlRestoreQuery, item map[string]any, persist func()) {
	t.Helper()
	must := func(sql string) string {
		v, e := bootstrap(ctx, sql)
		if e != nil {
			item["error"] = maintenanceAdminNativeError(e)
			persist()
			t.Fatal(e)
		}
		return v
	}
	query := func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, base, op.JobID, sql)
	}
	clientCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- mysqlMaintenanceAdminCommandAt(clientCtx, base, op.JobID, "mysql", []string{"--batch", "--raw", "--unbuffered"}, strings.NewReader("SET SESSION sql_log_bin=OFF;START TRANSACTION;INSERT INTO m432_owned.rows_owned VALUES(99);DO SLEEP(300);COMMIT;\n"), io.Discard)
	}()
	deadline := time.Now().Add(20 * time.Second)
	held := false
	for time.Now().Before(deadline) {
		if must("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER="+mysqlUTF8Literal(r.Administrator.User)+" AND INFO='DO SLEEP(300)';\n") == "1" {
			held = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !held {
		t.Fatal("post-drain source client not actually running")
	}
	drops, injected := 0, false
	driftQuery := func(c context.Context, sql string) (string, error) {
		if strings.Contains(sql, ";DROP USER ") {
			drops++
		}
		v, e := bootstrap(c, sql)
		if e == nil && strings.HasPrefix(sql, "KILL CONNECTION ") && !injected {
			_, e = bootstrap(c, mysqlMaintenanceLocalACL+"ALTER USER 'm432_original'@'localhost' ACCOUNT LOCK;\n")
			injected = e == nil
		}
		return v, e
	}
	if e := retireMySQLMaintenanceAdminSourceAt(ctx, base, op.JobID, decision, driftQuery, query); e == nil || drops != 0 || !injected {
		t.Fatal("post-drain access drift covered by DROP", e)
	}
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("original transaction committed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("original client survived")
	}
	if must("SELECT COUNT(*) FROM m432_owned.rows_owned WHERE id=99;\n") != "0" || must("SELECT account_locked FROM mysql.user WHERE User='m432_original' AND Host='localhost';\n") != "Y" {
		t.Fatal("external lock/rollback evidence missing")
	}
	stored, e := readMySQLMaintenanceAdminAt(base, op.JobID)
	if e != nil || stored.Phase != "dropping" || stored.Secret == "" {
		t.Fatal("original pending administrator lost", e)
	}
	journal, e := readMySQLMaintenanceCleanupAt(base, stored)
	if e != nil || len(journal.Attempts) != 1 || journal.Attempts[0].Phase != "draining" || len(journal.Attempts[0].Sessions) != 1 {
		t.Fatal("original drain attempt lost", e)
	}
	item["post_drain_foreign_lock_retained"], item["DROP_count_before_explicit_retry"], item["original_cleanup_attempt"] = true, drops, journal.Attempts[0]
	persist()
	// Reverse only the exact extra lock introduced by this QA producer.
	must(mysqlMaintenanceLocalACL + "ALTER USER 'm432_original'@'localhost' ACCOUNT UNLOCK;\n")
	unit := "panel-m432-drain-fence-" + op.JobID + ".service"
	out, e := exec.CommandContext(ctx, "systemd-run", "--unit="+unit, "--property=Type=exec", "--property=CPUQuota=100%", "--property=MemoryMax=16M", "--property=MemorySwapMax=0", "/bin/sleep", "300").CombinedOutput()
	if e != nil {
		t.Fatal("owned fence unit", e, string(out))
	}
	defer exec.Command("systemctl", "stop", unit).Run()
	if e = exec.CommandContext(ctx, "systemctl", "stop", unit).Run(); e != nil {
		t.Fatal(e)
	}
	fenceCalls := 0
	fence := func(c context.Context) error {
		fenceCalls++
		raw, e := exec.CommandContext(c, "systemctl", "show", unit, "-p", "MainPID,ControlPID,ActiveState,Job").Output()
		if e != nil {
			return e
		}
		props := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			k, v, _ := strings.Cut(line, "=")
			props[k] = v
		}
		if props["MainPID"] != "0" || props["ControlPID"] != "0" || props["ActiveState"] != "inactive" || props["Job"] != "" && props["Job"] != "0" {
			return errors.New("owned QA worker not stopped")
		}
		raw, e = os.ReadFile("/sys/fs/cgroup/system.slice/" + unit + "/cgroup.procs")
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if strings.TrimSpace(string(raw)) != "" {
			return errors.New("owned QA cgroup not empty")
		}
		return nil
	}
	next := core.ID()
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, base, op.JobID, next, decision, bootstrap, fence); e != nil {
		t.Fatal("post-drift explicit original cleanup", e)
	}
	stored, e = readMySQLMaintenanceAdminAt(base, op.JobID)
	if e != nil || stored.Phase != "retired" || stored.Secret != "" {
		t.Fatal("post-drift secret not retired", e)
	}
	final, e := readMySQLMaintenanceCleanupAt(base, stored)
	if e != nil || len(final.Attempts) != 2 || !reflect.DeepEqual(journal.Attempts[0], final.Attempts[0]) || final.Attempts[1].Phase != "completed" {
		t.Fatal("post-drift old attempt overwritten", e)
	}
	if must("SELECT GROUP_CONCAT(id ORDER BY id) FROM m432_owned.rows_owned;\n") != "7" || must("SELECT account_locked FROM mysql.user WHERE User='m432_original' AND Host='localhost';\n") != "N" {
		t.Fatal("post-drift original business access changed")
	}
	item["new_post_drain_scope_only"], item["old_unknown_attempt_unchanged"], item["fresh_QA_fence_calls"], item["explicit_retry_attempt"] = true, true, fenceCalls, next
	raw, _ := os.ReadFile(filepath.Join(base, op.JobID+".administrator.json"))
	item["retired_record_SHA256"] = core.Hash(string(raw))
	raw, _ = os.ReadFile(filepath.Join(base, op.JobID+".administrator-cleanup.json"))
	item["cleanup_record_SHA256"] = core.Hash(string(raw))
	item["passed"] = true
	persist()
}

func TestMySQLMaintenanceLocalACLActualCleanup(t *testing.T) {
	if os.Getenv("PANEL_M432_LOCAL_ACL") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 local ACL acceptance")
	}
	runMySQLMaintenanceLocalACLActual(t, false)
}

func TestMySQLMaintenanceCleanupActualPostDrainDrift(t *testing.T) {
	if os.Getenv("PANEL_M432_POST_DRAIN") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit new post-drain drift scope")
	}
	runMySQLMaintenanceLocalACLActual(t, true)
}

func runMySQLMaintenanceLocalACLActual(t *testing.T, onlyDrift bool) {
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := os.ReadFile(q + "/m421-controller.json")
	if e != nil || core.Hash(string(raw)) != "f2a53d3c66bd18ef5ded1a38fbea066c4844be52de55b14919a504b6ea6ebc73" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original seed", e)
	}
	base := q + "/m432-local-acl-v1"
	if onlyDrift {
		base = q + "/m432-local-acl-v3"
	}
	if e = os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_Core_Root_job": false, "real_TCP_reply_lost": false, "production_dispatch_fence_tested": false, "cases": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	for _, s := range seed.Cases {
		t.Run(s.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + s.Server.ReleaseID
			registry := vb + "/source"
			for _, d := range []string{vb, registry} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			req := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: s.Server, Database: s.Delivered, Backup: s.Backup, LocalBinaryLog: true}
			item := map[string]any{"request": req, "passed": false}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			persist()
			defer builtinNativeStop(t, registry, req, item, persist)
			rec, e := prepareMySQLRehearsalAt(ctx, registry, mysqlBackups, req)
			if e != nil {
				item["error"] = maintenanceAdminNativeError(e)
				persist()
				t.Fatal(e)
			}
			p, _ := planMySQLRehearsal(req)
			item["record"], item["budget"] = rec, builtinNativeBudget(t, ctx, p)
			persist()
			raw, e := rehearsalPrivateBytes(filepath.Join(registry, req.AttemptID), "root.cnf", 4096)
			if e != nil {
				t.Fatal(e)
			}
			configSHA := core.Hash(string(raw))
			bootstrap := maintenanceAdminNativeBootstrap(ctx, registry, req, configSHA)
			must := func(sql string) string {
				v, e := bootstrap(ctx, sql)
				if e != nil {
					item["error"] = maintenanceAdminNativeError(e)
					persist()
					t.Fatal(e)
				}
				return v
			}
			must("CREATE DATABASE m432_owned;CREATE TABLE m432_owned.rows_owned(id INT PRIMARY KEY);INSERT INTO m432_owned.rows_owned VALUES(7);CREATE USER 'm432_original'@'localhost' ACCOUNT UNLOCK;\n")
			if must("SELECT @@GLOBAL.log_bin,@@SESSION.sql_log_bin;\n") != "1\t1" {
				t.Fatal("actual binary logging not enabled")
			}
			positionSQL := "SHOW MASTER STATUS;\n"
			if strings.HasPrefix(s.Backup.Version, "8.4.") {
				positionSQL = "SHOW BINARY LOG STATUS;\n"
			}
			position := must(positionSQL)
			if position == "" {
				t.Fatal("missing actual binlog position")
			}
			item["binlog_before"] = position
			persist()
			ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
			if e != nil {
				t.Fatal(e)
			}
			runtime, _ := runtimecatalog.Find(s.Server.ReleaseID)
			cliSHA, e := wafNativeFileSHA(ctx, runtime.CLI(), 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			dumpSHA, e := wafNativeFileSHA(ctx, runtime.Prefix()+"/bin/mysqldump", 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s.Server, Database: s.Delivered, PreviousDatabase: &s.Delivered, Backup: s.Backup, Restore: &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}}
			op.Database.Revision++
			op.Database.LastJobID = op.JobID
			consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: op.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
			r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, vb, op, consent, mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}, configSHA, bootstrap)
			if e != nil {
				t.Fatal(e)
			}
			item["operation"], item["consent"], item["administrator_binding"], item["secret_SHA256"] = op, consent, r.Binding, r.SecretSHA
			persist()
			decision := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("m432 original id7")}
			if e = ensureMySQLMaintenanceAdminAt(ctx, vb, op.JobID, bootstrap); e != nil {
				t.Fatal(e)
			}
			if onlyDrift {
				runMySQLMaintenancePostDrainActual(t, ctx, vb, op, r, decision, bootstrap, item, persist)
				return
			}
			query := func(c context.Context, sql string) (string, error) {
				return mysqlMaintenanceAdminQueryAt(c, vb, op.JobID, sql)
			}
			g, e := prepareMySQLRestoreMaintenanceWithAdminAt(ctx, vb, op.JobID)
			if e != nil {
				t.Fatal(e)
			}
			guardName := vb + "/" + op.JobID + ".maintenance.json"
			before, _ := os.ReadFile(guardName)
			must(mysqlMaintenanceLocalACL + "ALTER USER 'm432_original'@'localhost' ACCOUNT LOCK;\n")
			mutations := 0
			observe := func(c context.Context, sql string) (string, error) {
				if !strings.HasPrefix(sql, "SELECT ") {
					mutations++
				}
				return query(c, sql)
			}
			if e = releaseMySQLRestoreMaintenanceAt(ctx, vb, op.JobID, decision, observe); e == nil || mutations != 0 {
				t.Fatal("prepared foreign lock undone", e)
			}
			after, _ := os.ReadFile(guardName)
			if string(before) != string(after) || must("SELECT account_locked FROM mysql.user WHERE User='m432_original' AND Host='localhost';\n") != "Y" {
				t.Fatal("prepared foreign lock/guard changed")
			}
			item["prepared_foreign_lock_refused_without_write"] = true
			persist()
			must(mysqlMaintenanceLocalACL + "ALTER USER 'm432_original'@'localhost' ACCOUNT UNLOCK;\n")
			if e = enterMySQLRestoreMaintenanceAt(ctx, vb, op.JobID, query); e != nil {
				t.Fatal(e)
			}
			if e = releaseMySQLRestoreMaintenanceAt(ctx, vb, op.JobID, decision, query); e != nil {
				t.Fatal(e)
			}
			item["maintenance_binding"] = g.Binding
			if got := must(positionSQL); got != position {
				t.Fatal("temporary CREATE/GRANT/LOCK/UNLOCK advanced binary log")
			}
			// A real old connection holds a real uncommitted write during teardown.
			clientCtx, stopClient := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() {
				done <- mysqlMaintenanceAdminCommandAt(clientCtx, vb, op.JobID, "mysql", []string{"--batch", "--raw", "--unbuffered"}, strings.NewReader("SET SESSION sql_log_bin=OFF;START TRANSACTION;INSERT INTO m432_owned.rows_owned VALUES(99);DO SLEEP(300);COMMIT;\n"), io.Discard)
			}()
			defer stopClient()
			wait := time.Now().Add(20 * time.Second)
			held := false
			for time.Now().Before(wait) {
				if must("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER="+mysqlUTF8Literal(r.Administrator.User)+" AND INFO='DO SLEEP(300)';\n") == "1" {
					held = true
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !held {
				t.Fatal("original dedicated client not actually holding transaction")
			}
			drops := 0
			lost := func(c context.Context, sql string) (string, error) {
				if strings.Contains(sql, ";DROP USER ") {
					drops++
					return "", errors.New("explicit test callback before SQL delivery; not real lost TCP")
				}
				return bootstrap(c, sql)
			}
			if e = retireMySQLMaintenanceAdminSourceAt(ctx, vb, op.JobID, decision, lost, query); e == nil || drops != 1 {
				t.Fatal("unknown DROP not preserved", e)
			}
			select {
			case clientErr := <-done:
				if clientErr == nil {
					t.Fatal("old transaction committed")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("old dedicated client still running")
			}
			if must("SELECT COUNT(*) FROM m432_owned.rows_owned WHERE id=99;\n") != "0" {
				t.Fatal("old transaction not rolled back")
			}
			stored, e := readMySQLMaintenanceAdminAt(vb, op.JobID)
			if e != nil || stored.Phase != "dropping" {
				t.Fatal(e)
			}
			journal, e := readMySQLMaintenanceCleanupAt(vb, stored)
			if e != nil || len(journal.Attempts) != 1 || journal.Attempts[0].Phase != "dropping" || len(journal.Attempts[0].Sessions) != 1 {
				t.Fatal("original cleanup history", e)
			}
			item["old_client_IDs"], item["old_client_drained_and_id99_rolled_back"] = journal.Attempts[0].Sessions, true
			item["original_cleanup_attempt"] = journal.Attempts[0]
			persist()
			journalName := vb + "/" + op.JobID + ".administrator-cleanup.json"
			before, _ = os.ReadFile(journalName)
			if e = retireMySQLMaintenanceAdminSourceAt(ctx, vb, op.JobID, decision, lost, query); e == nil || drops != 1 {
				t.Fatal("unknown original DROP automatically replayed", e)
			}
			if _, e = mysqlMaintenanceAdminQueryAt(ctx, vb, op.JobID, "SELECT 1;\n"); e == nil {
				t.Fatal("dropping credential launched new client")
			}
			// This is a real QA worker/cgroup fence, not the installed dispatch unit.
			unit := "panel-m432-fence-" + op.JobID + ".service"
			out, e := exec.CommandContext(ctx, "systemd-run", "--unit="+unit, "--property=Type=exec", "--property=CPUQuota=100%", "--property=MemoryMax=16M", "--property=MemorySwapMax=0", "/bin/sleep", "300").CombinedOutput()
			if e != nil {
				t.Fatal("private fence unit", e, string(out))
			}
			defer exec.Command("systemctl", "stop", unit).Run()
			fenceCalls := 0
			fence := func(c context.Context) error {
				fenceCalls++
				out, e := exec.CommandContext(c, "systemctl", "show", unit, "-p", "MainPID,ControlPID,ActiveState,Job,ControlGroup").Output()
				if e != nil {
					return e
				}
				props := map[string]string{}
				for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
					k, v, _ := strings.Cut(line, "=")
					props[k] = v
				}
				if props["MainPID"] != "0" || props["ControlPID"] != "0" || props["ActiveState"] != "inactive" || props["Job"] != "" && props["Job"] != "0" {
					return errors.New("original QA worker still live")
				}
				group := "/sys/fs/cgroup/system.slice/" + unit
				raw, e := os.ReadFile(group + "/cgroup.procs")
				if e != nil && !errors.Is(e, os.ErrNotExist) {
					return e
				}
				if strings.TrimSpace(string(raw)) != "" {
					return errors.New("original QA worker cgroup not empty")
				}
				return nil
			}
			newAttempt := core.ID()
			if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, vb, op.JobID, newAttempt, decision, bootstrap, fence); e == nil {
				t.Fatal("live worker fence accepted")
			}
			after, _ = os.ReadFile(journalName)
			if string(before) != string(after) {
				t.Fatal("live fence refusal rewrote attempt")
			}
			if e = exec.CommandContext(ctx, "systemctl", "stop", unit).Run(); e != nil {
				t.Fatal(e)
			}
			if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, vb, op.JobID, journal.Attempts[0].ID, decision, bootstrap, fence); e == nil {
				t.Fatal("old attempt SQL replayed")
			}
			if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, vb, op.JobID, newAttempt, decision, bootstrap, fence); e != nil {
				t.Fatal("explicit cleanup retry", e)
			}
			stored, e = readMySQLMaintenanceAdminAt(vb, op.JobID)
			if e != nil || stored.Phase != "retired" || stored.Secret != "" {
				t.Fatal("original secret not retired", e)
			}
			final, e := readMySQLMaintenanceCleanupAt(vb, stored)
			if e != nil || len(final.Attempts) != 2 || !reflect.DeepEqual(final.Attempts[0], journal.Attempts[0]) || final.Attempts[1].Phase != "completed" {
				t.Fatal("old attempt overwritten", e)
			}
			item["explicit_retry_attempt"], item["fresh_QA_fence_calls"], item["old_unknown_attempt_unchanged"] = newAttempt, fenceCalls, true
			persist()
			if got := must(positionSQL); got != position {
				t.Fatal("temporary cleanup ACL advanced binary log")
			}
			item["binlog_after_all_temporary_ACL"] = position
			must("INSERT INTO m432_owned.rows_owned VALUES(8);\n")
			businessPosition := must(positionSQL)
			if businessPosition == position || must("SELECT @@GLOBAL.log_bin,@@SESSION.sql_log_bin;\n") != "1\t1" {
				t.Fatal("ordinary business logging disabled")
			}
			item["binlog_after_ordinary_insert"] = businessPosition
			if must("SELECT GROUP_CONCAT(id ORDER BY id) FROM m432_owned.rows_owned;\n") != "7,8" {
				t.Fatal("owned business rows drifted")
			}
			name := vb + "/" + op.JobID + ".administrator.json"
			before, _ = os.ReadFile(name)
			if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, vb, op.JobID, core.ID(), decision, func(context.Context, string) (string, error) { t.Fatal("retired SQL replay"); return "", nil }, fence); e != nil {
				t.Fatal(e)
			}
			after, _ = os.ReadFile(name)
			if string(before) != string(after) {
				t.Fatal("retired record changed")
			}
			item["passed"], item["retired_record_SHA256"], item["cleanup_record_SHA256"] = true, core.Hash(string(after)), func() string { v, _ := os.ReadFile(journalName); return core.Hash(string(v)) }()
			persist()
		})
	}
	passed := !t.Failed()
	for _, c := range report["cases"].([]map[string]any) {
		if c["passed"] != true || c["cleanup_phase"] != "completed" || c["cleanup_error"] != "" {
			passed = false
		}
	}
	report["passed"] = passed
	persist()
}
