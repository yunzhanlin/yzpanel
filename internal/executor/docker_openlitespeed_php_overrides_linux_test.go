//go:build linux

package executor

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestOpenLiteSpeedPHPOverridesPreserveUnrelatedConfiguration(t *testing.T) {
	const original = "docRoot /srv/site\nphpIniOverride {\n  php_value memory_limit 128M # kept\n  php_admin_flag log_errors On\n}\nrewrite {\n  enable 1\n}\n"
	memory, execution := 96, 35
	got, before, after, err := renderOpenLiteSpeedPHPOverrides(original, core.OpenLiteSpeedPHPOverrides{MemoryMiB: &memory, MaxExecutionSeconds: &execution})
	if err != nil || before.MemoryMiB == nil || *before.MemoryMiB != 128 || before.MaxExecutionSeconds != nil ||
		after.MemoryMiB == nil || *after.MemoryMiB != memory || after.MaxExecutionSeconds == nil || *after.MaxExecutionSeconds != execution {
		t.Fatalf("PHP overrides were not accurately rendered: %v", err)
	}
	want := strings.Replace(original, "128M # kept", "96M # kept", 1)
	want = strings.Replace(want, "  php_admin_flag log_errors On\n", "  php_admin_flag log_errors On\n  php_admin_value max_execution_time 35\n", 1)
	if got != want {
		t.Fatalf("unexpected change:\n%s", got)
	}
	inherit := 0
	restored, _, after, err := renderOpenLiteSpeedPHPOverrides(got,
		core.OpenLiteSpeedPHPOverrides{MemoryMiB: &inherit, MaxExecutionSeconds: &inherit})
	if err != nil || after.MemoryMiB != nil || after.MaxExecutionSeconds != nil ||
		!strings.Contains(restored, "  # kept\n  php_admin_flag log_errors On\n") ||
		!strings.HasSuffix(restored, "rewrite {\n  enable 1\n}\n") {
		t.Fatalf("restore did not preserve unrelated config: %v\n%s", err, restored)
	}
}

func TestOpenLiteSpeedPHPOverridesRefuseAmbiguousOrUnscopedSettings(t *testing.T) {
	limit := 64
	for _, raw := range []string{
		"include other.conf\n",
		"phpIniOverride {\n php_value memory_limit 128M\n php_admin_value memory_limit 256M\n}\n",
		"phpIniOverride {\n php_flag memory_limit On\n}\n",
		"context / {\n phpIniOverride {\n  php_value memory_limit 128M\n }\n}\n",
		"phpIniOverride {\n php_value memory_limit -1\n}\n",
	} {
		if _, _, _, err := renderOpenLiteSpeedPHPOverrides(raw, core.OpenLiteSpeedPHPOverrides{MemoryMiB: &limit}); err == nil {
			t.Errorf("accepted ambiguous settings: %s", raw)
		}
	}
}

func TestOpenLiteSpeedPHPRefreshFollowsChangedValuesOnly(t *testing.T) {
	const base = "rewrite {\n  enable 0\n}\n"
	const differentRewrite = "rewrite {\n  enable 1\n}\n"
	const memory = "phpIniOverride {\n  php_admin_value memory_limit 128M\n}\n"
	plan := openLiteSpeedRewritePlan{
		project:   composeMetadata{TemplateID: core.OpenLiteSpeed194PHP8337Template},
		original:  base + memory,
		candidate: differentRewrite + memory,
	}
	if openLiteSpeedPHPOverridesChanged(plan) {
		t.Fatal("rewrite-only changes requested a shared PHP refresh")
	}
	plan.candidate = base
	if !openLiteSpeedPHPOverridesChanged(plan) {
		t.Fatal("removing the last PHP override did not request a PHP refresh")
	}
	plan.original, plan.candidate = plan.candidate, plan.original
	if !openLiteSpeedPHPOverridesChanged(plan) {
		t.Fatal("adding a PHP override did not request a PHP refresh")
	}
	plan.project.TemplateID = core.OpenLiteSpeed194Template
	if openLiteSpeedPHPOverridesChanged(plan) {
		t.Fatal("a non-PHP template requested a PHP refresh")
	}
}

func TestOpenLiteSpeedPHPRefreshMarkerCreatesWithoutFollowingLinks(t *testing.T) {
	base := t.TempDir()
	marker := filepath.Join(base, ".lsphp_restart.txt")
	script := strings.Replace(openLiteSpeedPHPRestartMarker, "/usr/local/lsws/admin/tmp", strconv.Quote(base), 1)
	script = strings.Replace(script, "$(id -u lsadm)", strconv.Itoa(os.Geteuid()), 1)
	run := func(action string) error {
		return exec.Command("/bin/sh", "-c", script, "php-refresh", action).Run()
	}
	if err := run("check"); err != nil {
		t.Fatal("missing marker should pass the read-only check", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("preflight created a marker or could not read it", err)
	}
	if err := run("refresh"); err != nil {
		t.Fatal("first refresh failed to publish its marker", err)
	}
	value := []byte("preserve the existing marker\n")
	if err := os.WriteFile(marker, value, 0644); err != nil {
		t.Fatal(err)
	}
	if err := run("refresh"); err != nil {
		t.Fatal("refresh did not accept its original marker", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != string(value) {
		t.Fatal("refresh changed marker bytes", err)
	}
	original := filepath.Join(base, "retained")
	if err := os.Rename(marker, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, marker); err != nil {
		t.Fatal(err)
	}
	if err := run("refresh"); err == nil {
		t.Fatal("refresh accepted a symbolic link")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, marker); err != nil {
		t.Fatal(err)
	}
	if err := run("refresh"); err == nil {
		t.Fatal("refresh accepted a hard-linked marker")
	}
	if data, err := os.ReadFile(original); err != nil || string(data) != string(value) {
		t.Fatal("a rejected marker changed the original file", err)
	}
}

func TestOpenLiteSpeedPHPUploadLimitsPreserveLegacyForms(t *testing.T) {
	const raw = "phpIniOverride {\r\n php_admin_value upload_max_filesize 1024K # one file\r\n php_value post_max_size 8388608\r\n php_admin_flag log_errors On\r\n}\r\n"
	upload, post := "2M", "3M"
	next, before, after, err := renderOpenLiteSpeedPHPOverrides(raw, core.OpenLiteSpeedPHPOverrides{
		UploadMaxSize: &upload, PostMaxSize: &post,
	})
	if err != nil || before.UploadMaxSize == nil || *before.UploadMaxSize != "1024K" ||
		after.PostMaxSize == nil || *after.PostMaxSize != post {
		t.Fatalf("existing upload quantities could not be verified: %v", err)
	}
	want := strings.NewReplacer("1024K", "2M", "8388608", "3M").Replace(raw)
	if next != want {
		t.Fatalf("unexpected upload settings:\n%s", next)
	}
	if _, _, _, err := renderOpenLiteSpeedPHPOverrides(raw, core.OpenLiteSpeedPHPOverrides{PostMaxSize: &upload, UploadMaxSize: &upload}); err == nil {
		t.Fatal("equal file and POST limits were accepted")
	}
	clear := ""
	_, _, after, err = renderOpenLiteSpeedPHPOverrides(next, core.OpenLiteSpeedPHPOverrides{
		UploadMaxSize: &clear, PostMaxSize: &clear,
	})
	if err != nil || after.UploadMaxSize != nil || after.PostMaxSize != nil {
		t.Fatal("reverting to inherited PHP upload limits failed", err)
	}
	const custom = "phpIniOverride {\n php_admin_value upload_max_filesize unknown\n}\n"
	memory := 128
	if next, _, _, err := renderOpenLiteSpeedPHPOverrides(custom, core.OpenLiteSpeedPHPOverrides{MemoryMiB: &memory}); err != nil ||
		!strings.Contains(next, "php_admin_value upload_max_filesize unknown") {
		t.Fatalf("previous PHP settings became unavailable due to a custom upload limit: %v", err)
	}
	if _, _, _, err := renderOpenLiteSpeedPHPOverrides(custom, core.OpenLiteSpeedPHPOverrides{UploadMaxSize: &upload}); err == nil {
		t.Fatal("unverified original upload setting was overwritten")
	}
}

func TestOpenLiteSpeedPHPInputLimitsPreserveExplicitZeroAndOriginalOptions(t *testing.T) {
	const raw = "# vhost\r\nphpIniOverride {\r\n  php_value max_input_vars 17 # form\r\n  php_admin_value upload_max_filesize 8M\r\n}\r\n"
	maxVars, maxUploads, inherit := 3, 0, -1
	next, before, after, err := renderOpenLiteSpeedPHPOverrides(raw, core.OpenLiteSpeedPHPOverrides{
		MaxInputVars: &maxVars, MaxFileUploads: &maxUploads,
	})
	if err != nil || before.MaxInputVars == nil || *before.MaxInputVars != 17 || before.MaxFileUploads != nil ||
		after.MaxInputVars == nil || *after.MaxInputVars != 3 || after.MaxFileUploads == nil || *after.MaxFileUploads != 0 ||
		!strings.Contains(next, "php_value max_input_vars 3 # form\r\n") ||
		!strings.Contains(next, "php_admin_value upload_max_filesize 8M\r\n") {
		t.Fatalf("input limit change changed unrelated config: %s: %v", next, err)
	}
	restored, _, after, err := renderOpenLiteSpeedPHPOverrides(next, core.OpenLiteSpeedPHPOverrides{
		MaxInputVars: &inherit, MaxFileUploads: &inherit,
	})
	if err != nil || after.MaxInputVars != nil || after.MaxFileUploads != nil || !strings.Contains(restored, "  # form\r\n") {
		t.Fatalf("reset did not remove only input limits: %s: %v", restored, err)
	}
	const custom = "phpIniOverride {\n  php_value max_file_uploads 1050\n}\n"
	if _, _, _, err := renderOpenLiteSpeedPHPOverrides(custom, core.OpenLiteSpeedPHPOverrides{MaxInputVars: &maxVars}); err == nil {
		t.Fatal("changed an ambiguous input-limit policy")
	}
	memory := 128
	if next, _, _, err := renderOpenLiteSpeedPHPOverrides(custom, core.OpenLiteSpeedPHPOverrides{MemoryMiB: &memory}); err != nil ||
		!strings.Contains(next, "php_value max_file_uploads 1050\n") {
		t.Fatalf("unmanaged input option blocked or was altered by the memory edit: %s: %v", next, err)
	}
}
