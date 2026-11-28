//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestMySQLMaintenanceManagedActualOriginalFences(t *testing.T) {
	if os.Getenv("PANEL_M433_MANAGED_FENCES") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit owned Debian12 original-job readonly acceptance")
	}
	runMySQLMaintenanceManagedActual(t, false)
}

func TestMySQLMaintenanceManagedActualOriginalsOnly(t *testing.T) {
	if os.Getenv("PANEL_M433_ORIGINALS_ONLY") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit missing original-job/client acceptance only")
	}
	runMySQLMaintenanceManagedActual(t, true)
}

func runMySQLMaintenanceManagedActual(t *testing.T, onlyOriginals bool) {
	host, _ := os.Hostname()
	if host != "lima-panel-legacy664-m410-debian12" {
		t.Fatal("foreign host")
	}
	const q = "/var/lib/panel-m410-qa"
	base := q + "/m433-managed-v2"
	if onlyOriginals {
		base = q + "/m433-managed-v4"
	}
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("original producer exists; observe only", e)
	}
	report := map[string]any{"passed": false, "source_installed": false, "normal_restore_default_enabled": false, "normal_cleanup_API_executed": false, "independent_cleanup_worker_implemented": false, "new_product_jobs": 0, "new_databases": 0, "new_accounts": 0, "originals": []map[string]any{}}
	persist := func() {
		if e := writeJSON(base+"/result.json", report); e != nil {
			t.Error(e)
		}
	}
	persist()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ids := []string{"30dab3e358a054da38bd6ba85ba22fa6", "cf8b3591280df7ca4a363043ed648c4a"}
	wantJobSHA := []string{"8d915442b6d4a420f7292eb059a20ce3289be770d9132e0af652a169daea237f", "d813e49fee1acf4daaa0099402d9fd82a2cd046bc17c386f119e4240d99349bf"}
	wantGuardSHA := []string{"07ab663acae42742e4e085bc5c11be4208462473d703dea8bf065fbacf726e12", "85eef09077f618e0d80cb7cb18ecc13473d0005c5dfb0f24847bece2520544be"}
	for i, id := range ids {
		t.Run(id, func(t *testing.T) {
			job, e := readMySQLJob(id)
			if e != nil {
				t.Fatal(e)
			}
			op := job.Operation
			jobFile := filepath.Join(mysqlJobs, id+".json")
			guardFile := filepath.Join(mysqlOverwrites, id+".json")
			js, e := wafNativeFileSHA(ctx, jobFile, 2<<20)
			if e != nil || js != wantJobSHA[i] {
				t.Fatal("original job bytes changed", e)
			}
			gs, e := wafNativeFileSHA(ctx, guardFile, 2<<20)
			if e != nil || gs != wantGuardSHA[i] {
				t.Fatal("original guard bytes changed", e)
			}
			item := map[string]any{"job_id": id, "server": op.Server, "job_SHA256": js, "guard_SHA256": gs, "passed": false}
			report["originals"] = append(report["originals"].([]map[string]any), item)
			persist()
			fs := managedMySQLMaintenanceFS()
			unlock, e := lockMySQLMaintenanceAuthorityAt(fs, op.Server.ID)
			if e != nil {
				t.Fatal(e)
			}
			defer unlock()
			if again, e := lockMySQLMaintenanceAuthorityAt(fs, op.Server.ID); e == nil {
				again()
				t.Fatal("same actual instance lock could be taken twice")
			}
			if deletion, e := lockMySQLBackupUse(true); e == nil {
				deletion.Close()
				t.Fatal("real archive deletion entered original cleanup retention window")
			}
			a, e := readMySQLMaintenanceAuthorityAt(fs, op)
			if e != nil || a.Decision.Outcome != "committed" || a.Decision.Revision != 2 || a.Instance.Server.Status != "creating" {
				item["authority_error"] = maintenanceAdminNativeError(e)
				persist()
				t.Fatal("original data decision", e)
			}
			if e = fenceMySQLMaintenanceDispatch(ctx, id); e != nil {
				t.Fatal("original real dispatch/cgroup not stopped", e)
			}
			files, e := holdMySQLMaintenanceArchives(ctx, fs.Backups, a)
			if e != nil || len(files) != 2 {
				t.Fatal("actual original selected/before archives", e)
			}
			for _, f := range files {
				if _, e = f.Seek(0, io.SeekStart); e != nil {
					t.Fatal(e)
				}
				f.Close()
			}
			configFile, e := openMySQLMaintenancePrivateFileAt(mysqlConfig(op.Server.ID), "root.cnf")
			if e != nil {
				t.Fatal(e)
			}
			config, e := io.ReadAll(io.LimitReader(configFile, 4097))
			configFile.Close()
			if e != nil || len(config) > 4096 {
				t.Fatal("original config fixture read", e)
			}
			release, _ := runtimecatalog.Find(op.Server.ReleaseID)
			cli, e := wafNativeFileSHA(ctx, release.CLI(), 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			dump, e := wafNativeFileSHA(ctx, release.Prefix()+"/bin/mysqldump", 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			// Read-only projection for this client's fixed-field factory. It is NOT a
			// fabricated persistent administrator record or a new product restore.
			r := mysqlMaintenanceAdminRecord{Operation: op, BootstrapConfigSHA: core.Hash(string(config)), Target: mysqlMaintenanceAdminTarget{ClientSHA: cli, DumpSHA: dump}}
			ep, e := observeMySQLMaintenanceEndpoint(ctx, func(c context.Context, sql string) (string, error) { return mysqlQuery(c, op.Server, sql) })
			if e != nil {
				t.Fatal(e)
			}
			r.Target.Endpoint = ep
			query, e := managedMySQLMaintenanceCleanupBootstrap(ctx, r)
			if e != nil {
				t.Fatal("original fixed descriptor client", e)
			}
			got, e := query(ctx, "SELECT @@version,CURRENT_USER(),@@port;\n")
			if e != nil || got != release.Version+"\troot@localhost\t"+strconv.Itoa(op.Server.Port) {
				t.Fatal("original readonly client identity", e)
			}
			for _, bad := range []string{"config-SHA", "client-SHA", "endpoint"} {
				v := r
				switch bad {
				case "config-SHA":
					v.BootstrapConfigSHA = core.Hash("foreign config")
				case "client-SHA":
					v.Target.ClientSHA = core.Hash("foreign binary")
				case "endpoint":
					v.Target.Endpoint.Port++
				}
				if _, e := managedMySQLMaintenanceCleanupBootstrap(ctx, v); e == nil {
					t.Fatal("changed original client accepted", bad)
				}
			}
			current, e := readMySQLMaintenanceAuthorityAt(fs, op)
			if e != nil || current.Binding != a.Binding {
				t.Fatal("readonly checks changed authority", e)
			}
			js2, e := wafNativeFileSHA(ctx, jobFile, 2<<20)
			if e != nil || js2 != js {
				t.Fatal("readonly job changed", e)
			}
			gs2, e := wafNativeFileSHA(ctx, guardFile, 2<<20)
			if e != nil || gs2 != gs {
				t.Fatal("readonly guard changed", e)
			}
			item["passed"], item["authority_binding"], item["data_decision"], item["root_config_SHA256"], item["actual_endpoint"], item["original_archive_FDs"], item["original_locks_and_dispatch_fenced"], item["readonly_fixed_root_client"] = true, a.Binding, a.Decision, r.BootstrapConfigSHA, ep, len(files), true, true
			persist()
		})
	}
	if !onlyOriginals {
		t.Run("canonical-QA-unit-only", func(t *testing.T) {
			id := core.ID()
			unit := "panel-mysql-job@" + id + ".service"
			if _, e := readMySQLJob(id); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("QA unit ID already has product job", e)
			}
			out, e := exec.CommandContext(ctx, "systemd-run", "--unit="+unit, "--property=Description=panel M433 isolated canonical unit observation only", "--property=Type=exec", "--property=CPUQuota=100%", "--property=MemoryMax=16M", "--property=MemorySwapMax=0", "--property=TasksMax=8", "/bin/sleep", "120").CombinedOutput()
			if e != nil {
				t.Fatal("owned QA unit", e, string(out))
			}
			defer exec.Command("systemctl", "stop", unit).Run()
			props, e := mysqlMaintenanceDispatchProperties(ctx, id)
			if e != nil || props["MainPID"] == "0" {
				t.Fatal("canonical QA process not actually live", e)
			}
			if e = fenceMySQLMaintenanceDispatch(ctx, id); e == nil {
				t.Fatal("live canonical unit treated as stopped")
			}
			before := props
			if e = exec.CommandContext(ctx, "systemctl", "stop", unit).Run(); e != nil {
				t.Fatal(e)
			}
			if e = fenceMySQLMaintenanceDispatch(ctx, id); e != nil {
				t.Fatal("stopped canonical QA unit/cgroup refused", e)
			}
			after, e := mysqlMaintenanceDispatchProperties(ctx, id)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = readMySQLJob(id); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("QA process created a product job", e)
			}
			report["canonical_QA_unit"] = map[string]any{"id": id, "unit": unit, "before": before, "after": after, "no_product_job_record": true, "manually_started_QA_not_Core_dispatch": true}
			persist()
		})
		t.Run("fixed-CLI-refusals-only", func(t *testing.T) {
			program := q + "/m433-v2-panel-executor"
			digest, e := wafNativeFileSHA(ctx, program, 1<<30)
			if e != nil {
				t.Fatal(e)
			}
			id := core.ID()
			runs := []map[string]any{}
			for _, args := range [][]string{{"--resume-mysql-maintenance-cleanup", id, "--socket=/tmp/forbidden"}, {"--inspect-mysql-maintenance-cleanup", id, "--resume-mysql-maintenance-cleanup", id}, {"--inspect-mysql-maintenance-cleanup", "../bad"}, {"--resume-mysql-maintenance-cleanup", id}, {"--inspect-mysql-maintenance-cleanup", id, "extra"}} {
				out, e := exec.CommandContext(ctx, program, args...).CombinedOutput()
				if e == nil {
					t.Fatal("invalid/missing original CLI accepted", args)
				}
				if len(out) > 4096 {
					t.Fatal("unexpected CLI output size")
				}
				runs = append(runs, map[string]any{"args": args, "refused": true, "output_SHA256": core.Hash(string(out))})
			}
			if _, e := readMySQLMaintenanceAdminAt(mysqlRestoreMaintenanceGuards, id); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("missing original CLI created a record", e)
			}
			report["CLI_refusals"] = runs
			report["CLI_program_SHA256"] = digest
			persist()
		})
	}
	passed := !t.Failed()
	for _, c := range report["originals"].([]map[string]any) {
		if c["passed"] != true {
			passed = false
		}
	}
	report["passed"] = passed
	persist()
}

func TestMySQLMaintenanceManagedActualCanonicalUnitOnly(t *testing.T) {
	if os.Getenv("PANEL_M433_CANONICAL_ONLY") != "1" || os.Geteuid() != 0 {
		t.Skip("explicit canonical cgroup acceptance on owned helper VM only")
	}
	host, _ := os.Hostname()
	if host != "lima-panel-cleanup-m399-debian12" {
		t.Fatal("foreign host")
	}
	for _, name := range []string{"/etc/systemd/system/panel-mysql-job@.service", "/usr/lib/systemd/system/panel-mysql-job@.service", "/lib/systemd/system/panel-mysql-job@.service"} {
		if _, e := os.Lstat(name); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("do not replace a real product dispatch template", e)
		}
	}
	const base = "/var/lib/panel-m399-qa/m433-canonical-v3"
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal("existing original producer; observe only", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	id := core.ID()
	unit := "panel-mysql-job@" + id + ".service"
	jobPath := filepath.Join(mysqlJobs, id+".json")
	if _, e := os.Lstat(jobPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("QA identity has a real job", e)
	}
	r := map[string]any{"passed": false, "id": id, "unit": unit, "no_product_job_record": true, "manually_started_QA_not_Core_dispatch": true, "normal_cleanup_API_executed": false}
	save := func() {
		if e := writeJSON(base+"/result.json", r); e != nil {
			t.Error(e)
		}
	}
	save()
	out, e := exec.CommandContext(ctx, "systemd-run", "--unit="+unit, "--property=Description=panel M433 isolated canonical unit observation only", "--property=Type=exec", "--property=CPUQuota=100%", "--property=MemoryMax=16M", "--property=MemorySwapMax=0", "--property=TasksMax=8", "/bin/sleep", "120").CombinedOutput()
	if e != nil {
		r["start_error"] = string(out)
		save()
		t.Fatal("owned canonical QA unit", e)
	}
	running := true
	defer func() {
		if running {
			_ = exec.Command("systemctl", "stop", unit).Run()
		}
	}()
	before, e := mysqlMaintenanceDispatchProperties(ctx, id)
	if e != nil || before["MainPID"] == "0" {
		t.Fatal("original QA process not actually live", e)
	}
	if e = fenceMySQLMaintenanceDispatch(ctx, id); e == nil {
		t.Fatal("live canonical QA dispatch accepted")
	}
	r["before"], r["live_refused"] = before, true
	save()
	if e = exec.CommandContext(ctx, "systemctl", "stop", unit).Run(); e != nil {
		t.Fatal(e)
	}
	running = false
	if e = fenceMySQLMaintenanceDispatch(ctx, id); e != nil {
		t.Fatal("stopped canonical cgroup refused", e)
	}
	after, e := mysqlMaintenanceDispatchProperties(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	r["after"] = after
	if _, e = os.Lstat(jobPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("QA process created product job", e)
	}
	r["passed"], r["stopped_cgroup_empty"] = true, true
	save()
}
