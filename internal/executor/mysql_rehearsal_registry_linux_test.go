//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMySQLRehearsalGlobalAdmissionCrossProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux admission lock required")
	}
	if base := os.Getenv("PANEL_REHEARSAL_LOCK_CHILD_ROOT"); base != "" {
		mode := os.Getenv("PANEL_REHEARSAL_LOCK_CHILD_MODE")
		f, err := lockMySQLRehearsalAdmission(base, true)
		if mode == "busy" {
			if err == nil {
				f.Close()
				t.Fatal("another process acquired original exclusive admission")
			}
		} else if mode == "free" {
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
		} else {
			t.Fatal("unknown private test mode")
		}
		return
	}
	parent := privateFixtureDir(t)
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(parent, "registry")
	lock, e := lockMySQLRehearsalAdmission(base, true)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	child := func(mode string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMySQLRehearsalGlobalAdmissionCrossProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), "PANEL_REHEARSAL_LOCK_CHILD_ROOT="+base, "PANEL_REHEARSAL_LOCK_CHILD_MODE="+mode)
		if raw, e := cmd.CombinedOutput(); e != nil {
			t.Fatal("separate original client", e, string(raw))
		}
	}
	child("busy")
	if f, e := lockMySQLRehearsalAdmission(base, false); e == nil {
		f.Close()
		t.Fatal("read-only admission check ignored in-flight start")
	}
	lock.Close()
	child("free")
	f, e := lockMySQLRehearsalAdmission(base, false)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 1 || entries[0].Name() != "admission.lock" {
		t.Fatal("checker created other files", e)
	}
}

func TestMySQLRehearsalRegistryKeepsUnknownEffects(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux rehearsal registry required")
	}
	parent := privateFixtureDir(t)
	if e := os.Chmod(parent, 0700); e != nil {
		t.Fatal(e)
	}
	base := filepath.Join(parent, "registry")
	lock, e := lockMySQLRehearsalAdmission(base, true)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
	in := rehearsalTestRequest()
	dir, e := mysqlRehearsalDirectory(base, in.AttemptID)
	if e != nil {
		t.Fatal(e)
	}
	lock, e = mysqlRehearsalLock(dir)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
	if records, e := readMySQLRehearsalRegistry(base); e != nil || len(records) != 0 {
		t.Fatal("unpublished empty private lock treated as effects", e)
	}
	rec := mysqlRehearsalRecord{Format: 1, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: strings.Repeat("a", 64), CredentialSHA256: strings.Repeat("b", 64), Phase: "starting", CreatedAt: core.Now(), UpdatedAt: core.Now()}
	for _, phase := range []string{"starting", "ready", "importing", "validated"} {
		t.Run(phase, func(t *testing.T) {
			rec.Phase = phase
			if e := writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
				t.Fatal(e)
			}
			records, e := readMySQLRehearsalRegistry(base)
			if e != nil || len(records) != 1 {
				t.Fatal(e)
			}
			if e := checkMySQLRehearsalSlot(records, map[string]bool{}, core.ID()); e == nil {
				t.Fatal("missing process handle erased original intent")
			}
			refs, e := mysqlRehearsalReferencesAt(t.Context(), base, in.Server.ReleaseID)
			if e != nil || len(refs) != 1 || refs[0].ID != in.AttemptID || refs[0].State != phase {
				t.Fatal("original runtime reference lost", refs, e)
			}
		})
	}
	rec.Phase = "stopped"
	if e = writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
		t.Fatal(e)
	}
	refs, e := mysqlRehearsalReferencesAt(t.Context(), base, in.Server.ReleaseID)
	if e != nil || len(refs) != 0 {
		t.Fatal("explicit stopped intent and absent original unit should drain", refs, e)
	}
	foreign := core.ID()
	unit := rehearsalUnitName(foreign)
	if e = checkMySQLRehearsalSlot([]mysqlRehearsalRecord{rec}, map[string]bool{unit: true}, foreign); e == nil {
		t.Fatal("unregistered live unit ignored")
	}
	t.Run("damaged", func(t *testing.T) {
		if e := atomicWrite(filepath.Join(dir, "record.json"), []byte(`{"format":1,"unknown":true}`), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := readMySQLRehearsalRegistry(base); e == nil {
			t.Fatal("damaged intent adopted")
		}
	})
	if e = os.Remove(filepath.Join(dir, "record.json")); e != nil {
		t.Fatal(e)
	}
	if e = atomicWrite(filepath.Join(dir, "root.cnf"), []byte("orphan credential"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Run("orphan_credential", func(t *testing.T) {
		if _, e := readMySQLRehearsalRegistry(base); e == nil {
			t.Fatal("missing journal with credential treated as empty")
		}
	})
	os.Remove(filepath.Join(dir, "root.cnf"))
	t.Run("linked_attempt", func(t *testing.T) {
		name := filepath.Join(base, foreign)
		if e := os.Symlink(dir, name); e != nil {
			t.Fatal(e)
		}
		defer os.Remove(name)
		if _, e := readMySQLRehearsalRegistry(base); e == nil {
			t.Fatal("linked attempt followed")
		}
	})
	t.Run("linked_journal", func(t *testing.T) {
		path := filepath.Join(dir, "record.json")
		if e := os.Symlink("missing.json", path); e != nil {
			t.Fatal(e)
		}
		defer os.Remove(path)
		if _, e := readMySQLRehearsalRegistry(base); e == nil {
			t.Fatal("dangling journal treated as missing")
		}
	})
	t.Run("unknown_root_entry", func(t *testing.T) {
		path := filepath.Join(base, "unknown")
		if e := os.WriteFile(path, []byte("x"), 0600); e != nil {
			t.Fatal(e)
		}
		defer os.Remove(path)
		if _, e := readMySQLRehearsalRegistry(base); e == nil {
			t.Fatal("unknown entry skipped")
		}
	})
	if _, e := os.Lstat(filepath.Join(dir, "record.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("read-only checks manufactured a replacement intent", e)
	}
}

func TestMySQLRehearsalUnitInventoryRejectsAmbiguity(t *testing.T) {
	id := core.ID()
	line := rehearsalUnitName(id) + " loaded activating start-pre panel mysql rehearsal\n"
	if units, e := parseMySQLRehearsalActiveUnits(line); e != nil || !units[rehearsalUnitName(id)] {
		t.Fatal(units, e)
	}
	for name, raw := range map[string]string{"foreign": "other.service loaded active running\n", "short": "panel-mysql-rehearsal-a.service loaded active running\n", "duplicate": line + line, "missing_fields": rehearsalUnitName(id) + " active\n", "unknown_load": strings.Replace(line, " loaded ", " not-found ", 1), "unexpected_state": strings.Replace(line, " activating ", " unknown ", 1)} {
		t.Run(name, func(t *testing.T) {
			if _, e := parseMySQLRehearsalActiveUnits(raw); e == nil {
				t.Fatal("ambiguous inventory accepted")
			}
		})
	}
	if _, e := parseMySQLRehearsalActiveUnits(""); e != nil {
		t.Fatal(e)
	}
}

// Retire's actual filesystem implementation must stop before moving a program
// when the new durable rehearsal inventory reports a pending original intent.
func TestMySQLRehearsalReferenceBlocksLifecycleMove(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux rehearsal registry required")
	}
	parent := privateFixtureDir(t)
	os.Chmod(parent, 0700)
	base := filepath.Join(parent, "registry")
	lock, e := lockMySQLRehearsalAdmission(base, true)
	if e != nil {
		t.Fatal(e)
	}
	lock.Close()
	in := rehearsalTestRequest()
	dir, e := mysqlRehearsalDirectory(base, in.AttemptID)
	if e != nil {
		t.Fatal(e)
	}
	rec := mysqlRehearsalRecord{Format: 1, Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: strings.Repeat("a", 64), CredentialSHA256: strings.Repeat("b", 64), Phase: "importing", CreatedAt: core.Now(), UpdatedAt: core.Now()}
	if e = writeJSON(filepath.Join(dir, "record.json"), rec); e != nil {
		t.Fatal(e)
	}
	r, _ := runtimecatalog.Find(in.Server.ReleaseID)
	l := lifecycleFS{base: filepath.Join(parent, "runtimes"), jobs: filepath.Join(parent, "lifecycle-jobs"), verify: func(context.Context, runtimecatalog.Release) error { return nil }}
	if e = os.Mkdir(l.jobs, 0700); e != nil {
		t.Fatal(e)
	}
	prefix, _, _ := l.paths(r)
	if e = os.MkdirAll(prefix+"/bin", 0755); e != nil {
		t.Fatal(e)
	}
	before := []byte("isolated lifecycle fixture; never executed")
	if e = os.WriteFile(prefix+"/bin/mysql", before, 0755); e != nil {
		t.Fatal(e)
	}
	l.references = func(release string) ([]core.RuntimeReference, error) {
		if release != in.Server.ReleaseID {
			t.Fatal("wrong lifecycle release")
		}
		return mysqlRehearsalReferencesAt(context.Background(), base, release)
	}
	if _, e = l.apply(t.Context(), core.ID(), r.ID, "retire"); e == nil || !strings.Contains(e.Error(), "mysql_rehearsal") {
		t.Fatal("lifecycle move ignored pending rehearsal", e)
	}
	after, e := os.ReadFile(prefix + "/bin/mysql")
	if e != nil || string(before) != string(after) {
		t.Fatal("protected fixture program moved", e)
	}
}

func TestMySQLRehearsalFixedCheckerCLI(t *testing.T) {
	binary := os.Getenv("PANEL_MYSQL_REHEARSAL_CLI")
	if binary == "" {
		t.Skip("explicit own Linux source CLI required")
	}
	if os.Geteuid() != 0 || filepath.Dir(binary) != "/var/lib/panel-m333-qa" || filepath.Base(binary) != "m397-executor-cli-v1" {
		t.Fatal("unbound private source checker")
	}
	_, before := os.Lstat(mysqlRehearsals)
	if !errors.Is(before, os.ErrNotExist) {
		t.Fatal("fixed production registry not empty; no fixture may replace it")
	}
	if out, e := exec.CommandContext(t.Context(), binary, "--check-mysql-rehearsals").CombinedOutput(); e != nil {
		t.Fatal("initial actual fixed checker", string(out), e)
	}
	for name, args := range map[string][]string{"false": {"--check-mysql-rehearsals=false"}, "extra_path": {"--check-mysql-rehearsals", "/tmp/arbitrary"}, "additional_flag": {"--check-mysql-rehearsals", "--socket=/tmp/arbitrary"}, "mixed_mutation": {"--check-mysql-rehearsals", "--recover-security-apps"}} {
		t.Run(name, func(t *testing.T) {
			if out, e := exec.CommandContext(t.Context(), binary, args...).CombinedOutput(); e == nil {
				t.Fatal("nonclosed source CLI accepted", string(out))
			}
		})
	}
	if _, after := os.Lstat(mysqlRehearsals); !errors.Is(after, os.ErrNotExist) {
		t.Fatal("read-only CLI created production registry", after)
	}
}
