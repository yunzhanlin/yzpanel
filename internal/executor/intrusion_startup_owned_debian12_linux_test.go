//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM522QA = "/var/lib/panel-m511-qa/m522-normal-startup-v2"

func intrusionM522Machine() error {
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, ee := os.Executable()
	machine, me := os.ReadFile("/etc/machine-id")
	if he != nil || be != nil || ee != nil || me != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || exe != filepath.Join(intrusionM522QA, "executor.test") || os.Geteuid() != 0 {
		return fmt.Errorf("fixed owned M522 machine/boot/program identity")
	}
	return nil
}

func intrusionM522Observer() int {
	fail := func(err any) int { fmt.Fprintln(os.Stderr, err); return 1 }
	if err := intrusionM522Machine(); err != nil || len(os.Args) != 3 {
		return fail("owned observer identity/arguments")
	}
	id, attempt, err := intrusionBackendRecoveryKeyParts(os.Args[2])
	if err != nil {
		return fail(err)
	}
	program, err := intrusionBackendProgramRead(filepath.Join(intrusionM522QA, "executor.test"), false)
	if err != nil {
		return fail(err)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM522QA, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	validate := func(ctx context.Context, a intrusionBackendArm) error {
		if err := s.requireIntrusionBackendObserverUnit(ctx, a); err != nil {
			return err
		}
		live, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", intrusionBackendObserverUnit(id, attempt), "--property="+intrusionBackendObserverPropertiesFor(a.Guard))
		if err != nil {
			return err
		}
		root, err := os.OpenRoot(s.Config.SecurityDir)
		if err != nil {
			return err
		}
		defer root.Close()
		return intrusionBackendExclusiveWrite(root, "m522-observer-live-unit.txt", []byte(live))
	}
	out, err := s.observeIntrusionBackendAt(ctx, id, attempt, program, validate)
	if err != nil {
		return fail(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return fail(err)
	}
	if out.State != "not_published" {
		return 2
	}
	return 0
}

func TestOwnedM522NormalStartupPublicationProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M522_STARTUP") != "debian12-normal-file-publication" {
		t.Skip("fixed owned normal startup file journey")
	}
	if err := intrusionM522Machine(); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM522QA, "security"), StateDir: filepath.Join(intrusionM522QA, "state"), SitesDir: filepath.Join(intrusionM522QA, "sites"), ConfDir: filepath.Join(intrusionM522QA, "conf")})
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	program, err := intrusionBackendProgramRead(filepath.Join(intrusionM522QA, "executor.test"), false)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.prepareIntrusionStartupAt(ctx, lock, program)
	if err != nil {
		t.Fatal("actual startup preparation/arm/normal guard Save", err)
	}
	if out.Guard.Startup == nil || out.Guard.Startup.Manager.PID != "449" || out.Guard.Startup.Manager.InvocationID != "0632ddf8ceae42fb828a83b074e82581" || len(out.Guard.Kernel.CurrentTiming.Bans) != 0 {
		t.Fatal("original normal source changed")
	}
	root, err := os.OpenRoot(intrusionM522QA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	prepared, _ := intrusionBackendGuardEncode(map[string]any{"ID": out.Guard.ID, "Attempt": out.Guard.Attempt, "guard_sha256": hardeningJournalDigest(out.Raw), "program_sha256": program.SHA256, "scope": "actual stock service and kernel; private security journal; no API or daemon restart; empty ban set"})
	if err = intrusionBackendExclusiveWrite(root, "prepared.json", prepared); err != nil {
		t.Fatal(err)
	}
	c, err := s.beginIntrusionStartupFiles(ctx, lock, out.Guard, out.Raw)
	if err != nil {
		t.Fatal("actual fixed file control", err)
	}
	defer c.Close()
	for _, name := range []string{"launcher", "service-dropin"} {
		if err = c.Publish(ctx, name); err != nil {
			t.Fatal("actual fixed file publish", name, err)
		}
	}
	if err = s.intrusionStartupNoBackendDispatch(lock, out.Guard, out.Raw); err != nil {
		t.Fatal(err)
	}
	data, _, err := c.records()
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := intrusionBackendGuardEncode(map[string]any{"PID": os.Getpid(), "ID": out.Guard.ID, "Attempt": out.Guard.Attempt, "guard_sha256": hardeningJournalDigest(out.Raw), "launcher_receipt_sha256": hardeningJournalDigest(data["launcher.receipt.json"]), "dropin_receipt_sha256": hardeningJournalDigest(data["service-dropin.receipt.json"]), "actual_normal_guard_Save": true, "both_fixed_files_published": true, "no_backend_dispatch": true, "normal_API_or_daemon_restart_passed": false})
	if err = intrusionBackendExclusiveWrite(root, "cut-ready.json", proof); err != nil {
		t.Fatal(err)
	}
	for {
		time.Sleep(time.Second)
	} // The external controller kills this exact original process.
}

func TestOwnedM522ExplicitOriginalFileRetraction(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M522_RECOVER") != "debian12-original-explicit-file-retraction" {
		t.Skip("explicit original failed observer recovery only")
	}
	const original = "/var/lib/panel-m511-qa/m522-normal-startup-v1"
	const qa = "/var/lib/panel-m511-qa/m522-explicit-recovery-v1"
	host, _ := os.Hostname()
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, _ := os.Executable()
	if host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || exe != qa+"/executor.test" || os.Geteuid() != 0 {
		t.Fatal("fixed explicit recovery source")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: original + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	g, raw, err := s.intrusionBackendGuardPending()
	if err != nil || g.ID != "12fe62da7aa67157db36e9b379159ea6" || g.Attempt != "dba4b35e70286ce243c2359e4b74123b" || hardeningJournalDigest(raw) != "7e3de78ab329e452b2c9dad02d37c2845771d9deea19376f205f36176ec4d5bb" {
		t.Fatal("original guard changed", err)
	}
	arm, err := s.intrusionBackendObserverArmRead(g.ID, g.Attempt)
	if err != nil || arm.Program.Path != original+"/executor.test" || arm.Program.SHA256 != "95746894245374980f332e43e79a6e9cc80eaa34a329e03585e63a1a6c2fae9b" {
		t.Fatal("original arm/program", err)
	}
	u := intrusionBackendObserverUnit(g.ID, g.Attempt)
	status, err := RunCommand(ctx, "/usr/bin/systemctl", "show", u, "--property=MainPID,ControlPID,Result,ExecMainStatus")
	if err != nil {
		t.Fatal(err)
	}
	props, err := intrusionBackendObserverProps(status)
	if err != nil || props["MainPID"] != "0" || props["ControlPID"] != "0" || props["ExecMainStatus"] != "1" || props["Result"] != "exit-code" {
		t.Fatal("original observer not terminal", err, status)
	}
	r, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := intrusionBackendObserverRead(r, "fence.json")
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionBackendObserverRecordDecode(fence, arm, "fenced"); err != nil {
		t.Fatal(err)
	}
	retracted, err := s.retractIntrusionStartupFiles(ctx, lock, g, raw)
	if err != nil || !retracted {
		t.Fatal("explicit original file retraction", err)
	}
	_, after, err := s.intrusionBackendGuardPending()
	if err != nil || hardeningJournalDigest(after) != hardeningJournalDigest(raw) {
		t.Fatal("original guard changed", err)
	}
	for _, leaf := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		if _, err = os.Lstat("/" + leaf); !os.IsNotExist(err) {
			t.Fatal("target still present", err)
		}
	}
	proof, _ := intrusionBackendGuardEncode(map[string]any{"passed": true, "control_id": core.ID(), "original_guard_kept": true, "original_failed_observer_not_restarted": true, "files_retracted": true, "normal_API_or_service_recovery_passed": false})
	q, err := os.OpenRoot(qa)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err = intrusionBackendExclusiveWrite(q, "explicit-retraction-proof.json", proof); err != nil {
		t.Fatal(err)
	}
}
