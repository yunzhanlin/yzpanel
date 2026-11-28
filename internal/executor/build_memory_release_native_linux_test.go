//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This probes real admission under two independent, finite cgroups. It does
// not compile PHP or modify the original install units or resource budgets.
func TestBoundedPHPNativeCgroupAdmission(t *testing.T) {
	if os.Getenv("PANEL_QA_PHP_ADMISSION_NATIVE") != "1" {
		t.Skip("explicit owned Debian12 admission unit required")
	}
	host, _ := os.Hostname()
	binary, _ := os.Executable()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || binary != "/var/lib/panel-m333-qa/m360-executor-tests" {
		t.Fatal("not the explicit private native admission environment")
	}
	mode := os.Getenv("PANEL_QA_PHP_ADMISSION_MODE")
	if mode != "low" && mode != "tight" {
		t.Fatal("unknown admission probe mode")
	}
	r, _ := runtimecatalog.Find("php-8.3.36")
	available, admissionErr := admitRuntimeReleaseBuild(r, "", os.ReadFile)
	if mode == "low" && (admissionErr == nil || available >= 832<<20) {
		t.Fatal("real low cgroup admitted new PHP", available, admissionErr)
	}
	if mode == "tight" && (admissionErr != nil || available < 832<<20 || available >= 1024<<20) {
		t.Fatal("real bounded headroom did not distinguish the reviewed recipe", available, admissionErr)
	}
	if _, oldErr := admitRuntimeBuild("php", "", os.ReadFile); oldErr == nil {
		t.Fatal("historical integer-table floor was relaxed")
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	cg := strings.TrimSpace(strings.TrimPrefix(string(data), "0::"))
	root := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cg, "/"))
	wantHigh, wantMax := "536870912\n", "671088640\n"
	if mode == "tight" {
		wantHigh, wantMax = "1006632960\n", "1073741824\n"
	}
	for name, want := range map[string]string{"memory.high": wantHigh, "memory.max": wantMax, "memory.swap.max": "0\n"} {
		got, readErr := os.ReadFile(filepath.Join(root, name))
		if readErr != nil || string(got) != want {
			t.Fatal("actual probe unit budget differs", name, string(got), readErr)
		}
	}
	message := ""
	if admissionErr != nil {
		message = admissionErr.Error()
	}
	proof := map[string]any{"mode": mode, "available_bytes": available, "new_recipe_admitted": admissionErr == nil, "historical_floor_still_rejected": true, "observed_error": message, "cgroup": cg, "jobs": runtimeBuildJobs(), "PHP_compiled": false}
	data, _ = json.MarshalIndent(proof, "", "  ")
	f, err := os.OpenFile("/var/lib/panel-m333-qa/m360-native-PHP/admission-"+mode+".json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
