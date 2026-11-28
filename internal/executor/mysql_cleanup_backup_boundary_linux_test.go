//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestMySQLCleanupPrivateStateNotPortableMetadata(t *testing.T) {
	id := strings.Repeat("a", 32)
	worker := strings.Repeat("b", 32)
	for _, name := range []string{
		"var/lib/panel-executor/mysql-rehearsals/" + id + "/record.json",
		"var/lib/panel-executor/mysql-rehearsals/" + id + "/root.cnf",
		"var/lib/panel-executor/mysql-rehearsals/" + id + "/cleanup.json",
		"var/lib/panel-executor/mysql-rehearsals/" + id + "/cleanup-worker-" + worker + ".json",
		"var/lib/private/panel-mysql-rehearsal-" + id + "/data/mysql.ibd",
		"var/lib/panel-mysql-rehearsal-" + id + "/mysql.pid",
		"run/panel-mysql-rehearsal-" + id + "/mysql.sock",
		"etc/systemd/system/" + mysqlCleanupUnit(id, worker),
	} {
		t.Run(name, func(t *testing.T) {
			if validSystemArchivePath(name) {
				t.Fatal("native ephemeral state entered portable metadata allowlist")
			}
			inputs := []systemSource{{"var/lib/panel/panel.db", "/private/snapshot"}, {"var/lib/panel/credential-key", "/private/key"}, {name, "/private/foreign"}}
			if validateSystemSourcePaths(inputs) == nil {
				t.Fatal("collector accepted a native cleanup state source")
			}
		})
	}
}

func TestMySQLCleanupServiceIntentCannotBeRestored(t *testing.T) {
	files := serviceTestFiles()
	o := serviceTestObservation(t, files)
	specs, e := systemServiceSpecs(files)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range specs {
		if strings.HasPrefix(s.Unit, "panel-mysql-rehearsal-") || strings.HasPrefix(s.Unit, "panel-mysql-cleanup-") {
			t.Fatal("transient unit was exported as desired service")
		}
	}
	extra := o.Capture.Services[0]
	extra.Unit = mysqlCleanupUnit(strings.Repeat("a", 32), strings.Repeat("b", 32))
	o.Capture.Services = append(o.Capture.Services, extra)
	if validateSystemServiceCapture(&o.Capture, files) == nil {
		t.Fatal("authenticated capture accepted an unbound transient cleanup unit")
	}
}
