//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func TestWAFEngineTargetReadyRecordRejectsCrossProgramBinding(t *testing.T) {
	legacy := wafFixtureReadyRecord()
	legacy.NginxReleaseID = "nginx-system"
	if err := wafBuildRecordContract(legacy); err != nil {
		t.Fatal("explicit system target rejected", err)
	}
	target := runtimecatalog.Nginx[0]
	record := wafFixtureReadyRecord()
	record.NginxReleaseID, record.NginxVersion, record.NginxBinary = target.ID, target.Version, target.CLI()
	nginx, ok := wafNginxBuildSource(target.Version)
	if !ok {
		t.Fatal("catalog target has no pinned build source")
	}
	record.SourceSHA = map[string]string{}
	for _, source := range append(wafEngineSources(), nginx) {
		record.SourceSHA[source.Name] = source.SHA256
	}
	if err := wafBuildRecordContract(record); err != nil {
		t.Fatal("fixed inactive program contract rejected", err)
	}
	for name, change := range map[string]func(*wafEngineBuildRecord){
		"system-path":    func(v *wafEngineBuildRecord) { v.NginxBinary = "/usr/sbin/nginx" },
		"other-version":  func(v *wafEngineBuildRecord) { v.NginxVersion = "1.24.0" },
		"system-target":  func(v *wafEngineBuildRecord) { v.NginxReleaseID = "nginx-system" },
		"arbitrary-path": func(v *wafEngineBuildRecord) { v.NginxReleaseID = "/usr/sbin/nginx" },
		"non-nginx":      func(v *wafEngineBuildRecord) { v.NginxReleaseID = runtimecatalog.PHP[0].ID },
	} {
		t.Run(name, func(t *testing.T) {
			v := record
			change(&v)
			if err := wafBuildRecordContract(v); err == nil {
				t.Fatal("ready artifact rebound to another program")
			}
		})
	}
}

// These checks touch only fresh, individually removed UUID control records on
// the existing independent QA host. They never start a compiler or change a
// Nginx selector, module, service or website. Service responses are simulated.
func TestWAFEngineTargetControlNativeQA(t *testing.T) {
	if os.Getenv("PANEL_WAF_TARGET_QA") != "m327" {
		t.Skip("explicit owned QA invocation required")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-panel-recovery608-m296-clean-debian12" || os.Geteuid() != 0 {
		t.Fatal("refuse production, frozen observation or unknown machine")
	}
	s := nativeWAFService()
	before, err := os.ReadFile(nginxActiveFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		after, err := os.ReadFile(nginxActiveFile)
		if err != nil || string(after) != string(before) {
			t.Error("control test changed real Nginx selection", err)
		}
	}()
	for _, directory := range []string{wafEngineRequests, wafEngineCancellations} {
		_, err := os.Lstat(directory)
		created := os.IsNotExist(err)
		if err := s.wafOwnedDirectory(directory, true); err != nil {
			t.Fatal(err)
		}
		if created {
			t.Cleanup(func() {
				if err := os.Remove(directory); err != nil { // Only an empty owned directory.
					t.Error("new QA control directory did not become empty", err)
				}
			})
		}
	}
	newID := func() string {
		id := core.ID()
		t.Cleanup(func() {
			for _, directory := range []string{wafEngineRequests, wafEngineCancellations} {
				if err := os.Remove(filepath.Join(directory, id+".json")); err != nil && !os.IsNotExist(err) {
					t.Error(err)
				}
			}
		})
		return id
	}
	target := "nginx-1.30.4"
	if _, err := s.wafBuildNginxTarget(target); err != nil {
		t.Fatal("existing inactive runtime unavailable; do not install it from this test", err)
	}
	id := newID()
	if err := s.createWAFEngineControlTarget(wafEngineRequests, id, target); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(wafEngineRequests, id+".json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"", "nginx-system", "nginx-1.31.5"} {
		if err := s.createWAFEngineControlTarget(wafEngineRequests, id, other); err == nil {
			t.Fatal("existing root request rebound", other)
		}
		if _, err := s.startWAFEngineBuildTarget(context.Background(), id, other); err == nil {
			t.Fatal("replayed start rebound", other)
		}
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(original) {
		t.Fatal("request evidence changed", err)
	}
	s.Config.Run = func(_ context.Context, binary string, args ...string) (string, error) {
		if binary != "/usr/bin/systemctl" || len(args) != 3 || args[0] != "show" || args[2] != "panel-waf-engine-build@"+id+".service" {
			t.Fatal("test attempted a privileged mutation", binary, args)
		}
		return "LoadState=loaded\nActiveState=active\nResult=success\nExecMainStartTimestampMonotonic=10\n", nil
	}
	out, err := s.wafEngineStatus(context.Background(), id)
	if err != nil || out.NginxReleaseID != target || out.State != "running" || !out.BuildOnly {
		t.Fatal("running status lost binding before compiler record exists", out, err)
	}
	refs, err := s.wafEngineRuntimeReferences(context.Background(), target)
	if err != nil || len(refs) != 1 || refs[0].ID != id || refs[0].State != "running" {
		t.Fatal("root inventory lost the in-progress target reservation", refs, err)
	}
	cancelled := newID()
	if err := s.createWAFEngineControl(wafEngineCancellations, cancelled); err != nil {
		t.Fatal(err)
	}
	out, err = s.startWAFEngineBuildTarget(context.Background(), cancelled, target)
	if err != nil || out.State != "failed" || out.NginxReleaseID != target {
		t.Fatal("cancel-before-dispatch lost target or started work", out, err)
	}
	if _, err := s.startWAFEngineBuildTarget(context.Background(), cancelled, "nginx-system"); err == nil {
		t.Fatal("cancelled request rebound")
	}
	refs, err = s.wafEngineRuntimeReferences(context.Background(), target)
	if err != nil || len(refs) != 1 || refs[0].ID != id {
		t.Fatal("cancelled build retained an unnecessary target reservation", refs, err)
	}
	for _, tc := range []struct{ directory, target string }{
		{wafEngineRequests, "/usr/sbin/nginx"}, {wafEngineRequests, "php-8.4.25"}, {wafEngineCancellations, target},
	} {
		bad := newID()
		data, _ := json.Marshal(wafEngineRequest{Format: 1, JobID: bad, CreatedAt: core.Now(), NginxReleaseID: tc.target})
		f, err := os.OpenFile(filepath.Join(tc.directory, bad+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal(writeErr, closeErr)
		}
		if _, err := readWAFEngineControlRecord(tc.directory, bad); err == nil {
			t.Fatal("damaged privileged control target trusted", tc)
		}
	}
	if _, err := readWAFEngineControlRecord("/tmp", strings.Repeat("a", 32)); err == nil {
		t.Fatal("nonfixed control directory accepted")
	}
}

func TestWAFEngineTargetExistingProgramNativeQA(t *testing.T) {
	id := os.Getenv("PANEL_WAF_TARGET_EXISTING_ENGINE")
	if id == "" {
		t.Skip("explicit existing-engine read-only QA invocation required")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-panel-recovery608-m296-clean-debian12" || os.Geteuid() != 0 || !core.ValidID(id) {
		t.Fatal("refuse unknown host or engine")
	}
	path := filepath.Join(wafEngineJobs, id+".json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWAFEngineProgramContext(context.Background(), id); err != nil {
		t.Fatal("existing actual engine program no longer verifies", err)
	}
	if err := VerifyWAFEngineBuild(id); err != nil {
		t.Fatal("current-program activation prerequisite no longer verifies", err)
	}
	out, err := nativeWAFService().wafEngineStatus(context.Background(), id)
	if err != nil || out.State != "ready" || !out.IntegrityVerified || !out.ABIValidated || !out.BuildOnly {
		t.Fatal("legacy installed engine inventory contract regressed", out, err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatal("read-only checks changed the original build record", err)
	}
}
