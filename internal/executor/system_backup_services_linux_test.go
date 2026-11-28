//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func serviceTestFiles() map[string][]byte {
	return map[string][]byte{"var/lib/panel/panel.db": []byte("private sqlite fixture"), "var/lib/panel/credential-key": []byte("private master fixture")}
}
func serviceTestObservation(t *testing.T, files map[string][]byte) systemServiceObservation {
	t.Helper()
	specs, err := systemServiceSpecs(files)
	if err != nil {
		t.Fatal(err)
	}
	o, err := captureSystemServices(context.Background(), func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/systemctl" {
			t.Fatal(name)
		}
		all := false
		for _, a := range args {
			if a == "--all" {
				all = true
			}
		}
		if !all {
			t.Fatal("empty systemd values omitted")
		}
		sep := 0
		for n, a := range args {
			if a == "--" {
				sep = n + 1
				break
			}
		}
		blocks := []string{}
		for _, unit := range args[sep:] {
			pid := "MainPID=0\n"
			if strings.HasSuffix(unit, ".timer") {
				pid = ""
			}
			blocks = append(blocks, fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n%sActiveEnterTimestampMonotonic=0\nInactiveEnterTimestampMonotonic=12", unit, pid))
		}
		return strings.Join(blocks, "\n\n") + "\n", nil
	}, specs)
	if err != nil {
		t.Fatal(err)
	}
	return o
}
func TestSystemServiceSnapshotIncludesBoundResources(t *testing.T) {
	v, _ := recoveryMariaDBPlanFixture(t)
	files := serviceTestFiles()
	for p, b := range v.files {
		files[p] = b
	}
	php := "11111111111111111111111111111111-php-8.4.25-cfg-0123456789abcdef01234567"
	files["etc/panel/php-sites/"+php+"/fpm.conf"] = []byte("[global]\n")
	specs, err := systemServiceSpecs(files)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, s := range specs {
		found[s.Unit] = true
	}
	if !found["panel-mariadb@11111111111111111111111111111111.service"] || !found["panel-php@"+php+".service"] {
		t.Fatal("configured services absent")
	}
	o := serviceTestObservation(t, files)
	if err = validateSystemServiceCapture(&o.Capture, files); err != nil {
		t.Fatal(err)
	}
}
func TestSystemServiceSnapshotRejectsUnboundResourceNames(t *testing.T) {
	for _, name := range []string{"foreign-php-8.4.25", "11111111111111111111111111111111-nginx-1.30.4", "11111111111111111111111111111111-php-8.4.25-cfg-bad"} {
		t.Run(name, func(t *testing.T) {
			files := serviceTestFiles()
			files["etc/panel/php-sites/"+name+"/fpm.conf"] = []byte("config")
			if _, err := systemServiceSpecs(files); err == nil {
				t.Fatal("unbound unit accepted")
			}
		})
	}
}
func TestSystemServiceSnapshotPreservesActualStates(t *testing.T) {
	files := serviceTestFiles()
	o := serviceTestObservation(t, files)
	for _, kind := range []string{"active_disabled", "failed_enabled", "active_masked", "absent"} {
		t.Run(kind, func(t *testing.T) {
			c := o.Capture
			c.Services = append([]systemServiceState(nil), c.Services...)
			s := &c.Services[0]
			switch kind {
			case "active_disabled":
				s.ActiveState = "active"
				s.SubState = "running"
			case "failed_enabled":
				s.ActiveState = "failed"
				s.SubState = "failed"
				s.Startup = "enabled"
			case "active_masked":
				s.ActiveState = "active"
				s.SubState = "running"
				s.Startup = "masked"
			case "absent":
				s.Present = false
				s.Startup = ""
			}
			if err := validateSystemServiceCapture(&c, files); err != nil {
				t.Fatal("real stable state discarded", err)
			}
		})
	}
}
func TestSystemServiceSnapshotRefusesMalformedObservation(t *testing.T) {
	spec := []systemServiceSpec{{Unit: "panel.service", Kind: "foundation"}}
	valid := "Id=panel.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=12\nActiveEnterTimestampMonotonic=34\nInactiveEnterTimestampMonotonic=0\n"
	for _, kind := range []string{"id", "missing", "duplicate", "pid", "load", "extra", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			raw := valid
			switch kind {
			case "id":
				raw = strings.ReplaceAll(raw, "Id=panel.service", "Id=foreign.service")
			case "missing":
				raw = strings.ReplaceAll(raw, "UnitFileState=enabled\n", "")
			case "duplicate":
				raw += "Id=panel.service\n"
			case "pid":
				raw = strings.ReplaceAll(raw, "MainPID=12", "MainPID=unknown")
			case "load":
				raw = strings.ReplaceAll(raw, "LoadState=loaded", "LoadState=error")
			case "extra":
				raw += "Foreign=property\n"
			case "truncated":
				raw = strings.Repeat("x", 24577)
			}
			if _, err := captureSystemServices(context.Background(), func(context.Context, string, ...string) (string, error) { return raw, nil }, spec); err == nil {
				t.Fatal("unsafe observation accepted")
			}
		})
	}
}
func TestSystemServiceSnapshotRequiresExactCoverageAndStableIdentity(t *testing.T) {
	files := serviceTestFiles()
	o := serviceTestObservation(t, files)
	for _, kind := range []string{"scope", "coverage", "unit", "role", "transient", "startup"} {
		t.Run(kind, func(t *testing.T) {
			c := o.Capture
			c.Services = append([]systemServiceState(nil), c.Services...)
			switch kind {
			case "scope":
				c.Scope = "all-system-services"
			case "coverage":
				c.Services = c.Services[1:]
			case "unit":
				c.Services[0].Unit = "sshd.service"
			case "role":
				c.Services[0].Kind = "mysql"
			case "transient":
				c.Services[0].ActiveState = "activating"
			case "startup":
				c.Services[0].Startup = "unknown"
			}
			if validateSystemServiceCapture(&c, files) == nil {
				t.Fatal("invented service state accepted")
			}
		})
	}
	second := serviceTestObservation(t, files)
	second.Identities[o.Capture.Services[0].Unit] = "replacement PID"
	if stableSystemServiceCapture(o, second) == nil {
		t.Fatal("replacement process not detected")
	}
}
func TestSystemServiceSnapshotArchiveRoundTripAndSourceRace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root metadata archive")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	key := filepath.Join(dir, "credential-key")
	os.WriteFile(db, []byte("private sqlite fixture"), 0600)
	os.WriteFile(key, []byte("private master fixture"), 0600)
	sources := []systemSource{{"var/lib/panel/panel.db", db}, {"var/lib/panel/credential-key", key}}
	capture := func([]systemServiceSpec) (systemServiceObservation, error) {
		return serviceTestObservation(t, serviceTestFiles()), nil
	}
	plain, m, err := makeSystemArchive(sources, 53, capture)
	if err != nil || m.ServiceState == nil {
		t.Fatal(err)
	}
	cipher, err := encryptSystemBundle(plain, "source-private-acceptance")
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifySystemBundle(cipher, "source-private-acceptance")
	if err != nil || v.manifest.ServiceState == nil {
		t.Fatal("authenticated intent lost", err)
	}
	if validateSystemServiceCapture(nil, serviceTestFiles()) != nil {
		t.Fatal("legacy unknown intent rejected")
	}
	for _, kind := range []string{"config", "process"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			collector := func([]systemServiceSpec) (systemServiceObservation, error) {
				calls++
				o := serviceTestObservation(t, serviceTestFiles())
				if calls == 2 {
					if kind == "config" {
						os.WriteFile(key, []byte("changed private fixture"), 0600)
					} else {
						o.Identities[o.Capture.Services[0].Unit] = "new process"
					}
				}
				return o, nil
			}
			if _, _, err := makeSystemArchive(sources, 53, collector); err == nil {
				t.Fatal("racing source archive accepted")
			}
			os.WriteFile(key, []byte("private master fixture"), 0600)
		})
	}
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "private master fixture") {
		t.Fatal("manifest leaked master key")
	}
}
