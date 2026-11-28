//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Private native acceptance only. It uses the exact runtime and an anonymous
// sealed credential, without exposing an input/fault option in product code.
func wholeFinishNativeApplication(ctx context.Context, release runtimecatalog.Release, socket, user, password, database, sql string) (string, error) {
	fd, e := unix.MemfdCreate("m437-private-application", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), "m437-private-application")
	defer f.Close()
	if _, e = f.WriteString("[client]\nprotocol=SOCKET\nsocket=" + socket + "\nuser=" + user + "\npassword=" + password + "\n"); e != nil {
		return "", e
	}
	if e = f.Chmod(0400); e != nil {
		return "", e
	}
	if _, e = f.Seek(0, 0); e != nil {
		return "", e
	}
	if _, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_WRITE); e != nil {
		return "", e
	}
	cmd := exec.CommandContext(ctx, release.CLI(), "--defaults-file=/proc/self/fd/3", "--default-character-set=utf8mb4", "--batch", "--skip-column-names", "--raw", "--binary-mode", "--local-infile=0", "--database="+database)
	cmd.Env, cmd.ExtraFiles, cmd.Stdin, cmd.WaitDelay = mysqlEnv(release), []*os.File{f}, strings.NewReader(sql), 2*time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out := &boundedBuffer{max: 8192}
	cmd.Stdout, cmd.Stderr = out, io.Discard
	if e = cmd.Run(); e != nil {
		return "", errors.New("private original application authentication or statement refused")
	}
	if out.truncated {
		return "", errors.New("private application output exceeded bound")
	}
	return strings.TrimSpace(out.String()), nil
}

func TestMySQLWholeRestoreActualReleasedAccessAndPendingFinalizer(t *testing.T) {
	if os.Getenv("PANEL_M437_FINISH") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 real release and retirement acceptance")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	const base = q + "/m437-finish-native-v3"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_full_restore_enabled": false, "normal_installed_Core_or_Root_API": false, "data_cutover_executed": false, "canonical_Root_process_executed": false, "cases": []map[string]any{}, "full_P0_passed": false}
	save := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	save()
	var seed struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Server    core.DatabaseServer `json:"server"`
			Delivered core.Database       `json:"delivered"`
			Backup    core.DatabaseBackup `json:"backup"`
		} `json:"cases"`
	}
	raw, e := rehearsalPrivateBytes(q, "m434-normal.json", 128<<10)
	if e != nil || core.Hash(string(raw)) != "5016c69df8439b9cca03b483d60f91bb50abe5751874d0a1bbb4f15f56e09ffd" || json.Unmarshal(raw, &seed) != nil || !seed.Passed || len(seed.Cases) != 2 {
		t.Fatal("original normal preconditions", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	for _, seed := range seed.Cases {
		if !t.Run(seed.Server.ReleaseID, func(t *testing.T) {
			vb := base + "/" + strings.ReplaceAll(seed.Server.ReleaseID, ".", "-")
			if e := os.Mkdir(vb, 0700); e != nil {
				t.Fatal(e)
			}
			sr := vb + "/source"
			fs := mysqlMaintenanceAuthorityFS{State: vb + "/state", Jobs: vb + "/jobs", Guards: vb + "/guards", Overwrites: vb + "/overwrites", Config: vb + "/config", Backups: vb + "/archives"}
			for _, d := range []string{sr, fs.State, fs.Jobs, fs.Guards, fs.Overwrites, fs.Config, fs.Backups} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			sourceIn := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: seed.Server, Database: seed.Delivered, Backup: seed.Backup}
			c := map[string]any{"request": sourceIn, "passed": false, "data_cutover_executed": false, "canonical_Root_process_executed": false, "guards": fs.Guards}
			report["cases"] = append(report["cases"].([]map[string]any), c)
			save()
			safeToStop := true
			defer func() {
				if safeToStop {
					builtinNativeStop(t, sr, sourceIn, c, save)
				} else {
					c["left_original_source_running_for_observation"] = true
					save()
				}
			}()
			rec, e := prepareMySQLRehearsalAt(ctx, sr, mysqlBackups, sourceIn)
			if e != nil {
				t.Error(e)
				return
			}
			p, _ := planMySQLRehearsal(sourceIn)
			dir := filepath.Join(sr, sourceIn.AttemptID)
			c["record"] = rec
			c["budget"] = builtinNativeBudget(t, ctx, p)
			save()
			query := func(sql string) (string, error) {
				return mysqlRehearsalQuery(ctx, dir, p, true, "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"+sql)
			}
			command := func(tool string, args []string, in io.Reader, out io.Writer) error {
				return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
			}
			s := seed.Server
			s.ID = core.ID()
			s.Name = "M437 private access close"
			if !core.ValidDatabaseServer(s) {
				t.Error("private acceptance server violates the unchanged product contract")
				return
			}
			db := core.Database{ID: core.ID(), ServerID: s.ID, Name: "m437_finish_" + strings.ReplaceAll(strings.TrimPrefix(s.ReleaseID, "mysql-"), ".", "_"), Status: "ready", Revision: 1, CreatedAt: core.Now()}
			db.Username = "db_" + db.ID[:20]
			password := core.ID() + core.ID()
			identity := core.DatabaseBackupDefiner{User: db.Username, Host: "localhost"}
			if _, e = query("CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;CREATE TABLE `" + db.Name + "`.business(id INT PRIMARY KEY,label VARCHAR(40));INSERT INTO `" + db.Name + "`.business VALUES(1,'café'),(2,'original');CREATE USER " + mysqlAccountNoBackslash(identity) + " IDENTIFIED BY '" + password + "';GRANT SELECT,INSERT ON `" + db.Name + "`.* TO " + mysqlAccountNoBackslash(identity) + ";SET GLOBAL event_scheduler=ON;"); e != nil {
				t.Error(e)
				return
			}
			ep, e := observeMySQLMaintenanceEndpoint(ctx, func(_ context.Context, sql string) (string, error) { return query(sql) })
			if e != nil {
				t.Error(e)
				return
			}
			release, _ := runtimecatalog.Find(s.ReleaseID)
			app := func(sql string) (string, error) {
				return wholeFinishNativeApplication(ctx, release, ep.Socket, db.Username, password, db.Name, sql)
			}
			if got, e := app("SELECT DATABASE(),CURRENT_USER();SELECT COUNT(*) FROM business;"); e != nil || got != db.Name+"\t"+db.Username+"@localhost\n2" {
				t.Error("initial exact original app authentication", e)
				return
			}
			backup, e := backupMySQLSnapshotWithClientAt(fs.Backups, s, db, core.DatabaseBackup{ID: core.ID(), ServerID: s.ID, DatabaseID: db.ID}, core.MySQLSnapshotTransaction, mysqlBackupClient{query: query, command: command})
			if e != nil {
				t.Error(e)
				return
			}
			op := core.DatabaseOperation{JobID: core.ID(), Action: "restore_database", Server: s, Database: db, PreviousDatabase: &db, Backup: backup, Restore: &core.DatabaseRestoreConfirmation{Format: 2, PauseInstanceEvents: true, DisconnectInstanceClients: true, LockInstanceAccounts: true}}
			op.Database.Revision++
			op.Database.LastJobID = op.JobID
			if !validDatabaseRestoreOperation(op) {
				t.Error("private original whole-restore operation violates the product contract")
				return
			}
			c["operation"] = op
			for _, d := range []string{filepath.Join(fs.Config, s.ID), filepath.Join(fs.Config, s.ID, "databases")} {
				if e := os.Mkdir(d, 0700); e != nil {
					t.Error(e)
					return
				}
			}
			for name, value := range map[string]any{filepath.Join(fs.Config, s.ID, "instance.json"): mysqlManifest{Server: s, Ready: true}, filepath.Join(fs.Config, s.ID, "databases", db.ID+".json"): db, filepath.Join(fs.Jobs, op.JobID+".json"): mysqlJob{Operation: op, Result: core.DatabaseResult{State: "running"}}} {
				if e = writeJSON(name, value); e != nil {
					t.Error(e)
					return
				}
			}
			for _, name := range []string{filepath.Join(fs.State, "runtime-lifecycle.lock"), filepath.Join(fs.Jobs, s.ID+".lock")} {
				if e = os.WriteFile(name, nil, 0600); e != nil {
					t.Error(e)
					return
				}
			}
			cliSHA, e := verifiedRuntimeFileSHA(release.CLI())
			if e != nil {
				t.Error(e)
				return
			}
			dumpSHA, e := verifiedRuntimeFileSHA(release.Prefix() + "/bin/mysqldump")
			if e != nil {
				t.Error(e)
				return
			}
			config, e := rehearsalPrivateBytes(dir, "root.cnf", 4096)
			if e != nil {
				t.Error(e)
				return
			}
			consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: op.JobID, AttemptID: core.ID(), ServerID: s.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
			bootstrap := func(_ context.Context, sql string) (string, error) { return query(sql) }
			r, e := prepareMySQLMaintenanceAdminSourceAt(ctx, fs.Guards, op, consent, mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: cliSHA, DumpSHA: dumpSHA}, core.Hash(string(config)), bootstrap)
			if e != nil {
				t.Error(e)
				return
			}
			safeToStop = false
			c["administrator"] = r.Administrator
			save()
			own := func(c context.Context, sql string) (string, error) {
				return mysqlMaintenanceAdminQueryAt(c, fs.Guards, op.JobID, sql)
			}
			if e = ensureMySQLMaintenanceAdminSourceAt(ctx, fs.Guards, op.JobID, bootstrap, own); e != nil {
				t.Error(e)
				return
			}
			if _, e = prepareMySQLRestoreMaintenanceWithAdminAt(ctx, fs.Guards, op.JobID); e != nil {
				t.Error(e)
				return
			}
			if e = enterMySQLRestoreMaintenanceAt(ctx, fs.Guards, op.JobID, own); e != nil {
				t.Error(e)
				return
			}
			if _, e = query("SELECT 1;"); e == nil {
				t.Error("original root was not locked")
				return
			}
			if _, e = app("SELECT COUNT(*) FROM business;"); e == nil {
				t.Error("original application was not locked")
				return
			}
			c["root_and_original_application_refused_while_quiescent"] = true
			unlock, e := lockMySQLMaintenanceAuthorityAt(fs, s.ID)
			if e != nil {
				t.Error(e)
				return
			}
			defer unlock()
			auths := 0
			closeOriginal := func(c context.Context) (core.DatabaseResult, error) {
				return finishMySQLWholeRestoreAt(c, fs, op, bootstrap, own, func(context.Context, mysqlRestoreMaintenance) error {
					auths++
					got, e := app("SELECT DATABASE(),CURRENT_USER();SELECT COUNT(*) FROM business;")
					if e != nil || !strings.HasPrefix(got, db.Name+"\t"+db.Username+"@localhost\n") {
						return errors.New("original private application did not authenticate")
					}
					if auths == 1 {
						return errors.New("explicit private interruption after access reopened and before retirement")
					}
					return nil
				})
			}
			first := finishMySQLWholeRestoreJobAt(ctx, fs, op, nil, closeOriginal)
			if first == nil {
				t.Error("explicit first closure interruption not retained")
				return
			}
			c["first_explicit_interruption"] = first.Error()
			g, e := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
			if e != nil || g.Phase != "released" {
				t.Error("original access not durably released", e)
				return
			}
			ar, e := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
			if e != nil || ar.Phase != "ready" || ar.Secret == "" {
				t.Error("administrator removed before original authentication closure", e)
				return
			}
			var firstJob mysqlJob
			if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &firstJob); e != nil || firstJob.Result.State != "failed" || firstJob.Result.DatabaseStatus != "needs_attention" || firstJob.Result.RestoreCleanup != nil {
				t.Error("first uncertain closure falsely ready", e)
				return
			}
			firstRaw, e := rehearsalPrivateBytes(fs.Jobs, op.JobID+".json", 2<<20)
			if e != nil {
				t.Error(e)
				return
			}
			if e = writeJSON(vb+"/first-attention.json", firstJob); e != nil {
				t.Error(e)
				return
			}
			c["first_attention_SHA256"] = core.Hash(string(firstRaw))
			if _, e = app("INSERT INTO business VALUES(44,'new-after-release');"); e != nil {
				t.Error("new accepted business write", e)
				return
			}
			if e = finishMySQLWholeRestoreJobAt(ctx, fs, op, nil, closeOriginal); e != nil {
				t.Error(e)
				return
			}
			c["original_application_authentications"] = auths
			ar, e = readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
			if e != nil || ar.Phase != "retired" || ar.Secret != "" {
				t.Error("original administrator not retired", e)
				return
			}
			got, e := app("SELECT id,label FROM business ORDER BY id;")
			if e != nil || got != "1\tcafé\n2\toriginal\n44\tnew-after-release" {
				t.Error("closure overwrote new accepted writes", e)
				return
			}
			c["business_after_finalizer"] = got
			kept, e := rehearsalPrivateBytes(fs.Jobs, op.JobID+".json", 2<<20)
			if e != nil {
				t.Error(e)
				return
			}
			if e = finishMySQLWholeRestoreJobAt(ctx, fs, op, nil, func(context.Context) (core.DatabaseResult, error) {
				t.Error("late canonical replayed closure")
				return core.DatabaseResult{}, errors.New("forbidden replay")
			}); e != nil {
				t.Error(e)
				return
			}
			again, e := rehearsalPrivateBytes(fs.Jobs, op.JobID+".json", 2<<20)
			if e != nil || !reflect.DeepEqual(again, kept) {
				t.Error("duplicate finalizer rewrote original pending", e)
				return
			}
			view, e := observeMySQLRestoreCleanupResultAt(ctx, fs, op)
			if e != nil || view.State != "failed" || view.DatabaseStatus != "ready" || view.RestoreCleanup.Outcome != "original_preserved" || view.RestoreCleanup.Revision != 1 {
				t.Error("wrong preserved-data final decision", e)
				return
			}
			if _, e = own(ctx, "SELECT 1;"); e == nil {
				t.Error("retired original admin opened new client")
				return
			}
			if got, e = query("SELECT CURRENT_USER();SELECT @@GLOBAL.event_scheduler,@@GLOBAL.offline_mode;"); e != nil || got != "root@localhost\nON\t0" {
				t.Error("original root/events/offline not restored", e)
				return
			}
			c["original_root_reopened"] = true
			c["administrator_retired_secret_absent"] = true
			c["new_accepted_write_preserved"] = true
			c["same_original_pending_bytes_unchanged"] = true
			c["final_view"] = view
			c["passed"] = true
			safeToStop = true
			save()
		}) {
			break
		}
	}
	report["passed"] = !t.Failed() && len(report["cases"].([]map[string]any)) == 2
	save()
}
