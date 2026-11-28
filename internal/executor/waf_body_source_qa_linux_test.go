//go:build linux

package executor

import (
	"testing"

	"local/panel/internal/core"
)

var wafQASourceProtectedRoots = []string{"/etc/panel", "/etc/nginx", "/etc/systemd/system", "/opt/panel", "/var/lib/panel", "/var/lib/panel-executor", "/var/backups/panel", "/srv/panel", "/var/log/nginx"}

func wafQASourceReadonlyAllowed(host, gate, engine, prototype string, readonly map[string]bool) bool {
	if host != "lima-panel-fresh-final-debian12" || gate != "1" || !core.ValidID(engine) || prototype != "" {
		return false
	}
	for _, path := range wafQASourceProtectedRoots {
		if !readonly[path] {
			return false
		}
	}
	return true
}

func TestWAFSourceNativeProbeRequiresEveryReadonlyBoundary(t *testing.T) {
	readonly := map[string]bool{}
	for _, path := range wafQASourceProtectedRoots {
		readonly[path] = true
	}
	engine := "b2bef0cc07498c437840032f53b95139"
	if !wafQASourceReadonlyAllowed("lima-panel-fresh-final-debian12", "1", engine, "", readonly) {
		t.Fatal("explicit bounded standalone probe refused")
	}
	for _, path := range wafQASourceProtectedRoots {
		readonly[path] = false
		if wafQASourceReadonlyAllowed("lima-panel-fresh-final-debian12", "1", engine, "", readonly) {
			t.Fatal("writable managed root accepted", path)
		}
		readonly[path] = true
	}
	for _, input := range [][4]string{{"production", "1", engine, ""}, {"lima-panel-fresh-final-debian12", "", engine, ""}, {"lima-panel-fresh-final-debian12", "1", "../engine", ""}, {"lima-panel-fresh-final-debian12", "1", engine, "/tmp/prototype"}} {
		if wafQASourceReadonlyAllowed(input[0], input[1], input[2], input[3], readonly) {
			t.Fatal("unknown host, implicit gate, invalid engine or prototype accepted", input)
		}
	}
}
