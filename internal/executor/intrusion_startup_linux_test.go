//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// Exact bytes from the authenticated Debian12 package. Other fixture program
// files below are inert test bytes, not a claim of installed binary identity.
const intrusionStartupVendorFixture = "[Unit]\nDescription=Fail2Ban Service\nDocumentation=man:fail2ban(1)\nAfter=network.target iptables.service firewalld.service ip6tables.service ipset.service nftables.service\nPartOf=firewalld.service\n\n[Service]\nType=simple\nEnvironment=\"PYTHONNOUSERSITE=1\"\nExecStart=/usr/bin/fail2ban-server -xf start\n# if should be logged in systemd journal, use following line or set logtarget to sysout in fail2ban.local\n# ExecStart=/usr/bin/fail2ban-server -xf --logtarget=sysout start\nExecStop=/usr/bin/fail2ban-client stop\nExecReload=/usr/bin/fail2ban-client reload\nRuntimeDirectory=fail2ban\nPIDFile=/run/fail2ban/fail2ban.pid\nRestart=on-failure\nRestartPreventExitStatus=0 255\nEnvironment=\"PYTHONNOUSERSITE=yes\"\n\n[Install]\nWantedBy=multi-user.target\n"

func intrusionStartupPropertiesFixture() map[string]string {
	v := map[string]string{}
	for _, key := range strings.Split(strings.TrimPrefix(intrusionStartupProperties, "--property="), ",") {
		v[key] = ""
	}
	for key, value := range map[string]string{"Id": "fail2ban.service", "MainPID": "1234", "ControlPID": "0", "ActiveState": "active", "SubState": "running", "InvocationID": core.ID(), "ControlGroup": "/system.slice/fail2ban.service", "Type": "simple", "Restart": "on-failure", "FragmentPath": "/lib/systemd/system/fail2ban.service", "Environment": "PYTHONNOUSERSITE=yes", "NeedDaemonReload": "no"} {
		v[key] = value
	}
	command := func(program, args string) string {
		return "{ path=" + program + " ; argv[]=" + program + " " + args + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	v["ExecStart"], v["ExecStop"], v["ExecReload"] = command("/usr/bin/fail2ban-server", "-xf start"), command("/usr/bin/fail2ban-client", "stop"), command("/usr/bin/fail2ban-client", "reload")
	return v
}

func intrusionStartupPropertiesRaw(v map[string]string) string {
	keys := make([]string, 0, len(v))
	for key := range v {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var out strings.Builder
	for _, key := range keys {
		out.WriteString(key + "=" + v[key] + "\n")
	}
	return out.String()
}

func intrusionStartupFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, intrusionStartupPlan) {
	t.Helper()
	s, lock, g := intrusionBackendGuardFixture(t)
	for _, name := range append([]string{intrusionStartupVendor}, intrusionStartupPrograms...) {
		path := s.systemPath("/" + name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		raw := []byte("inert fixture, never executed\n")
		mode := os.FileMode(0755)
		if name == intrusionStartupVendor {
			raw = []byte(intrusionStartupVendorFixture)
			mode = 0644
		}
		if err := os.WriteFile(path, raw, mode); err != nil {
			t.Fatal(err)
		}
	}
	image, err := s.readIntrusionStartupImage()
	if err != nil || intrusionStartupStockImage(image) != nil {
		t.Fatal("fixture stock graph", err, intrusionStartupStockImage(image))
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	properties := intrusionStartupPropertiesFixture()
	properties["MainPID"] = p.Observation.Legacy.PID
	v := intrusionStartupPlan{Format: 1, ID: g.ID, Attempt: g.Attempt, PreparationSHA256: hardeningJournalDigest(g.Preparation), BootID: p.BootID, Manager: intrusionRejoinManagerIdentity{Unit: "fail2ban.service", PID: p.Observation.Legacy.PID, Start: p.Observation.Legacy.ProcessStart, InvocationID: properties["InvocationID"], ControlGroup: properties["ControlGroup"]}, Properties: properties, Before: image, Files: []hardeningJournalChange{{Name: "launcher"}, {Name: "service-dropin"}}}
	v, err = intrusionStartupDerive(g, v)
	if err != nil {
		t.Fatal("fixture original startup plan", err)
	}
	return s, lock, g, v
}

func TestIntrusionStartupLoadedServiceClosedProtocol(t *testing.T) {
	for _, kind := range []string{"exact", "omitted-empty-arrays", "extra-start-pre", "extra-environment-file", "unknown-property", "duplicate", "missing-main", "custom-user", "wrong-fragment", "unapplied-definition", "additional-command", "custom-start", "aliased-pid", "invalid-status", "nonempty-control", "root-directory", "dropin", "environment"} {
		t.Run(kind, func(t *testing.T) {
			v := intrusionStartupPropertiesFixture()
			switch kind {
			case "omitted-empty-arrays":
				for _, key := range []string{"ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStopPost", "EnvironmentFiles"} {
					delete(v, key)
				}
			case "extra-start-pre":
				v["ExecStartPre"] = "arbitrary startup"
			case "extra-environment-file":
				v["EnvironmentFiles"] = "/etc/default/fail2ban"
			case "unknown-property":
				v["Other"] = "true"
			case "missing-main":
				delete(v, "MainPID")
			case "custom-user":
				v["User"] = "daemon"
			case "wrong-fragment":
				v["FragmentPath"] = "/run/systemd/system/fail2ban.service"
			case "unapplied-definition":
				v["NeedDaemonReload"] = "yes"
			case "additional-command":
				v["ExecStart"] += " " + v["ExecStart"]
			case "custom-start":
				v["ExecStart"] = strings.Replace(v["ExecStart"], "-xf start", "-f -c /custom start", 1)
			case "aliased-pid":
				v["ExecStart"] = strings.Replace(v["ExecStart"], "pid=0", "pid=00", 1)
			case "invalid-status":
				v["ExecStart"] = strings.Replace(v["ExecStart"], "status=0/0", "status=1/0", 1)
			case "nonempty-control":
				v["ControlPID"] = "4321"
			case "root-directory":
				v["RootDirectory"] = "/private"
			case "dropin":
				v["DropInPaths"] = "/etc/systemd/system/fail2ban.service.d/other.conf"
			case "environment":
				v["Environment"] += " PYTHONPATH=/private"
			}
			raw := intrusionStartupPropertiesRaw(v)
			if kind == "duplicate" {
				raw += "MainPID=1234\n"
			}
			_, err := intrusionStartupService(raw)
			if (err == nil) != (kind == "exact" || kind == "omitted-empty-arrays") {
				t.Fatal("wrong loaded graph admission", err)
			}
		})
	}
}

func TestIntrusionStartupFilesystemBeforeRejectsUnknownAndNeverRepairs(t *testing.T) {
	for _, kind := range []string{"exact", "launcher", "dropin", "type-wide-dropin", "override", "masked-override", "parent-link", "fifo", "hardlink", "vendor-change", "world-writable", "unknown-empty-file"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _, v := intrusionStartupFixture(t)
			path := s.systemPath("/" + intrusionStartupLauncher)
			switch kind {
			case "parent-link":
				path = s.systemPath("/" + intrusionStartupDropIn)
			case "dropin":
				path = s.systemPath("/etc/systemd/system/fail2ban.service.d/other.conf")
			case "type-wide-dropin":
				path = s.systemPath("/etc/systemd/system/service.d/other.conf")
			case "override", "masked-override":
				path = s.systemPath("/etc/systemd/system/fail2ban.service")
			case "vendor-change", "world-writable":
				path = s.systemPath("/" + intrusionStartupVendor)
			case "hardlink":
				path = s.systemPath("/usr/bin/python3.11")
			}
			if kind != "exact" {
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				var err error
				switch kind {
				case "masked-override":
					err = os.Symlink("/dev/null", path)
				case "parent-link":
					parent := filepath.Dir(path)
					if err = os.Remove(parent); err == nil {
						err = os.Symlink("/etc", parent)
					}
				case "fifo":
					err = unix.Mkfifo(path, 0600)
				case "hardlink":
					err = os.Link(path, path+".another")
				case "world-writable":
					err = os.Chmod(path, 0666)
				default:
					raw := []byte("foreign\n")
					if kind == "unknown-empty-file" {
						raw = nil
					}
					err = os.WriteFile(path, raw, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			image, err := s.readIntrusionStartupImage()
			if err == nil {
				err = intrusionStartupStockImage(image)
			}
			if (err == nil) != (kind == "exact") {
				t.Fatal("wrong filesystem admission", err)
			}
			if kind == "exact" && !reflect.DeepEqual(image, v.Before) {
				t.Fatal("readonly image changed")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("startup reader repaired or wrote state")
			}
		})
	}
}

func TestIntrusionStartupOriginalGuardBindingAndDerivedTargets(t *testing.T) {
	s, lock, g, v := intrusionStartupFixture(t)
	original, _ := intrusionBackendGuardEncode(g)
	g.Startup = &v
	g, err := intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := intrusionBackendGuardEncode(g)
	if _, err = intrusionBackendGuardDecode(raw); err != nil {
		t.Fatal("complete bound guard", err)
	}
	for _, kind := range []string{"other-job", "other-attempt", "other-preparation", "other-boot", "other-manager", "incomplete-pins", "unknown-pin", "changed-vendor-size", "unknown-data", "missing-absence", "conflicting-directory", "caller-source", "caller-command", "file-before", "extra-target", "bad-mode"} {
		t.Run(kind, func(t *testing.T) {
			var changed intrusionBackendGuard
			if json.Unmarshal(raw, &changed) != nil {
				t.Fatal("clone")
			}
			p := changed.Startup
			switch kind {
			case "other-job":
				p.ID = core.ID()
			case "other-attempt":
				p.Attempt = core.ID()
			case "other-preparation":
				p.PreparationSHA256 = core.Hash("foreign")
			case "other-boot":
				p.BootID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
			case "other-manager":
				p.Manager.InvocationID = core.ID()
			case "incomplete-pins":
				p.Before.Pins = p.Before.Pins[1:]
			case "unknown-pin":
				p.Before.Pins = append(p.Before.Pins, intrusionRejoinPin{Label: "zzz/unknown"})
			case "changed-vendor-size":
				for i := range p.Before.Pins {
					if p.Before.Pins[i].Label == intrusionStartupVendor {
						p.Before.Pins[i].Size++
					}
				}
			case "unknown-data":
				p.Before.Data["arbitrary"] = []byte("unknown")
			case "missing-absence":
				for i, pin := range p.Before.Pins {
					if !pin.Exists {
						p.Before.Pins = append(p.Before.Pins[:i], p.Before.Pins[i+1:]...)
						break
					}
				}
			case "conflicting-directory":
				p.Before.Pins = append(p.Before.Pins, intrusionRejoinPin{Label: "usr"})
				slices.SortFunc(p.Before.Pins, func(a, b intrusionRejoinPin) int { return strings.Compare(a.Label, b.Label) })
			case "caller-source":
				p.Files[0].After.Data = []byte("arbitrary python")
			case "caller-command":
				p.Files[1].After.Data = []byte("[Service]\nExecStart=/bin/sh\n")
			case "file-before":
				p.Files[0].Before = hardeningJournalFile{Exists: true, Mode: 0600, Owner: &fileOwner{}, Data: []byte("previous")}
			case "extra-target":
				p.Files = append(p.Files, p.Files[0])
			case "bad-mode":
				p.Files[0].After.Mode = 0777
			}
			body, _ := intrusionBackendGuardEncode(changed)
			if _, err := intrusionBackendGuardDecode(body); err == nil {
				t.Fatal("substituted startup plan accepted", kind)
			}
		})
	}
	// Stock/source fixtures cannot provide a live manager. Normal Save must
	// actually observe it, rather than ignore the attached plan and publish.
	calls := 0
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		calls++
		return intrusionStartupPropertiesRaw(v.Properties), nil
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if _, err = s.intrusionBackendGuardStore(lock, g); err == nil || calls != 1 {
		t.Fatal("normal Save ignored startup observation", err, calls)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("failed startup observation published a guard")
	}
	legacy := g
	legacy.Startup = nil
	again, _ := intrusionBackendGuardEncode(legacy)
	if !bytes.Equal(original, again) {
		t.Fatal("legacy guard bytes changed")
	}
	if _, err = intrusionBackendGuardDecode(append(original[:len(original)-2], []byte(",\n  \"startup\":null\n}\n")...)); err == nil {
		t.Fatal("explicit null alias accepted")
	}
}

func TestIntrusionStartupOwnedDebian12StockReadonly(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M520_STARTUP") != "debian12-stock-startup-readonly" {
		t.Skip("fixed owned stock startup readonly qualification")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	host, he := os.Hostname()
	machine, me := os.ReadFile("/etc/machine-id")
	if err != nil || he != nil || me != nil || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || host != "lima-panel-managed-m511-debian12" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" {
		t.Fatal("wrong owned source")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	qa := filepath.Dir(executable)
	const prefix = "/var/lib/panel-m511-qa/m520-source-v"
	number, parseErr := strconv.Atoi(strings.TrimPrefix(qa, prefix))
	if !strings.HasPrefix(qa, prefix) || parseErr != nil || number < 1 || number > 9 || qa != prefix+strconv.Itoa(number) {
		t.Fatal("wrong owned test program directory")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(qa, "security")})
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("startup observation mutated service")
		return "", nil
	}
	queries := 0
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/systemctl" || !slices.Equal(args, []string{"show", "fail2ban.service", "--all", intrusionStartupProperties}) && !slices.Equal(args, []string{"show", "fail2ban.service", intrusionRejoinManagerProperties}) {
			return "", errors.New("nonfixed readonly query")
		}
		queries++
		return RunCommand(ctx, name, args...)
	}
	first, err := s.readIntrusionStartupStock(context.Background())
	if err != nil {
		t.Fatal("actual stock startup graph", err)
	}
	second, err := s.readIntrusionStartupStock(context.Background())
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatal("actual graph changed", err)
	}
	if first.Manager.PID != "449" || first.Manager.InvocationID != "0632ddf8ceae42fb828a83b074e82581" || queries < 8 {
		t.Fatal("original manager not retained", first.Manager, queries)
	}
	raw, _ := json.MarshalIndent(map[string]any{"passed": true, "scope": "stock startup preflight and fixed program graph only; no publication/restart/normal API", "observation": first, "fixed_readonly_queries": queries, "normal_installed_acceptance": false, "full_P0_passed": false}, "", "  ")
	f, err := os.OpenFile(filepath.Join(qa, "startup-readonly-proof.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(append(raw, '\n'))
	ce := f.Close()
	if err != nil || ce != nil {
		t.Fatal(err, ce)
	}
	t.Log("original stock startup manager/program/source graph retained; no service/file/SQL/native mutation")
}
