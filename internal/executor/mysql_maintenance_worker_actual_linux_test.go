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

// This prepares a component cleanup prerequisite on NEW genuine normal672
// closed jobs. It does not claim that normal672 dispatched the new restore.
// Interruption is private to this test, never a public HTTP/CLI fault option.
func TestMySQLMaintenanceWorkerActualPrepareOwnedPending(t *testing.T) {
	if os.Getenv("PANEL_M434_PREPARE_PENDING") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit two new owned original jobs only")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	const dir = q + "/m434-pending-v2"
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal("original producer already exists; observe only", e)
	}
	report := map[string]any{"passed": false, "normal_new_default_used": false, "source_installed": false, "full_P0_passed": false, "cases": []map[string]any{}}
	save := func() {
		if e := writeJSON(dir+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	save()
	var input struct {
		Passed bool `json:"passed"`
		Cases  []struct {
			Name string `json:"name"`
			Job  string `json:"restore_job"`
		} `json:"cases"`
	}
	raw, e := rehearsalPrivateBytes(q, "m434-normal.json", 128<<10)
	if e != nil || json.Unmarshal(raw, &input) != nil || !input.Passed || len(input.Cases) != 2 {
		t.Fatal("original successful normal precondition report", e)
	}
	report["normal_preconditions_SHA256"] = core.Hash(string(raw))
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	for i, c := range input.Cases {
		t.Run(c.Name, func(t *testing.T) {
			name := []string{"m434_worker80", "m434_worker84"}[i]
			version := []string{"mysql-8.0.46", "mysql-8.4.11"}[i]
			job, e := readMySQLJob(c.Job)
			if e != nil {
				t.Fatal(e)
			}
			op := job.Operation
			if c.Name != name || op.Database.Name != name || op.Server.ReleaseID != version || job.Result.State != "succeeded" || op.Database.Revision != 2 {
				t.Fatal("not the two NEW owned normal jobs")
			}
			if _, e = readMySQLMaintenanceAdminAt(mysqlRestoreMaintenanceGuards, c.Job); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("original admin exists, do not prepare again", e)
			}
			fs := managedMySQLMaintenanceFS()
			unlock, e := lockMySQLMaintenanceAuthorityAt(fs, op.Server.ID)
			if e != nil {
				t.Fatal(e)
			}
			defer unlock()
			a, e := readMySQLMaintenanceAuthorityAt(fs, op)
			if e != nil {
				t.Fatal(e)
			}
			if e = fenceMySQLMaintenanceDispatch(ctx, c.Job); e != nil {
				t.Fatal(e)
			}
			files, e := holdMySQLMaintenanceArchives(ctx, fs.Backups, a)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				for _, f := range files {
					f.Close()
				}
			}()
			consent := mysqlRestoreMaintenanceConsent{Format: 1, JobID: c.Job, AttemptID: core.ID(), ServerID: op.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
			r, e := prepareManagedMySQLMaintenanceAdminAt(ctx, fs.Guards, op, consent)
			if e != nil {
				t.Fatal("managed creator", e)
			}
			root := mysqlMaintenanceManagedRootQuery(r)
			if e = ensureMySQLMaintenanceAdminAt(ctx, fs.Guards, c.Job, root); e != nil {
				t.Fatal("managed real CREATE", e)
			}
			g, e := prepareMySQLRestoreMaintenanceWithAdminAt(ctx, fs.Guards, c.Job)
			if e != nil || g.Phase != "prepared" {
				t.Fatal("real prepared guard", e)
			}
			own := func(cctx context.Context, sql string) (string, error) {
				return mysqlMaintenanceAdminQueryAt(cctx, fs.Guards, op.JobID, sql)
			}
			if e = releaseMySQLRestoreMaintenanceAt(ctx, fs.Guards, c.Job, a.Decision, own); e != nil {
				t.Fatal("prepared-only exact release", e)
			}
			// Own newly created administrator only. Existing application accounts and
			// event/offline settings have never been locked or changed by this test.
			intercepted := false
			stopBeforeDrop := func(cctx context.Context, sql string) (string, error) {
				if strings.HasPrefix(sql, mysqlMaintenanceLocalACL+"DROP USER ") {
					intercepted = true
					return "", errors.New("explicit component interruption before original DROP")
				}
				return root(cctx, sql)
			}
			e = retireMySQLMaintenanceAdminSourceAt(ctx, fs.Guards, c.Job, a.Decision, stopBeforeDrop, own)
			if e == nil || !intercepted {
				t.Fatal("expected exact private pre-DROP interruption", e)
			}
			r, e = readMySQLMaintenanceAdminAt(fs.Guards, c.Job)
			if e != nil || r.Phase != "dropping" || r.Secret == "" {
				t.Fatal("missing original pending administrator", e)
			}
			cleanup, e := readMySQLMaintenanceCleanupAt(fs.Guards, r)
			if e != nil || len(cleanup.Attempts) != 1 || cleanup.Attempts[0].Phase != "dropping" {
				t.Fatal("original partial cleanup history", e)
			}
			account, present, e := mysqlMaintenanceAdminOwnAccount(ctx, r, root)
			if e != nil || !present || account.Locked != "Y" {
				t.Fatal("own pending administrator not locked", e)
			}
			guard, e := readMySQLRestoreMaintenanceAt(fs.Guards, c.Job)
			if e != nil || guard.Phase != "released" || guard.Decision == nil || *guard.Decision != a.Decision {
				t.Fatal("original maintenance release", e)
			}
			adminRaw, e := rehearsalPrivateBytes(fs.Guards, c.Job+".administrator.json", maxMySQLRestoreMaintenance)
			if e != nil {
				t.Fatal(e)
			}
			cleanupRaw, e := rehearsalPrivateBytes(fs.Guards, c.Job+".administrator-cleanup.json", 128<<10)
			if e != nil {
				t.Fatal(e)
			}
			rows, e := root(ctx, "SELECT id,label FROM `"+name+"`.sample_rows ORDER BY id;\n")
			if e != nil || rows != "1\tm434-original\n2\tm434-second" {
				t.Fatal("actual target data changed", e)
			}
			item := map[string]any{"passed": true, "job_id": c.Job, "database": name, "server": op.Server, "administrator": r.Administrator, "binding": r.Binding, "authority_binding": a.Binding, "original_cleanup_id": cleanup.Attempts[0].ID, "administrator_SHA256": core.Hash(string(adminRaw)), "cleanup_SHA256": core.Hash(string(cleanupRaw)), "decision": a.Decision, "own_account_locked": true, "private_pre_DROP_interrupted": true, "normal_old_restore_not_replayed": true, "prepared_only_no_instance_isolation_entered": true, "rows": rows}
			report["cases"] = append(report["cases"].([]map[string]any), item)
			save()
			// Journal is deliberately left pending for the independent actual CLI.
			if _, e = os.Lstat(filepath.Join(fs.Guards, c.Job+".administrator-worker.json")); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("worker already exists", e)
			}
		})
	}
	report["passed"] = !t.Failed()
	save()
}
