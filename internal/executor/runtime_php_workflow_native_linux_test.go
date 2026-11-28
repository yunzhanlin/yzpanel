//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in uses the preserved PHP artifacts and a namespace-private
// copy of one existing site's binding/files. It never switches a real site,
// changes its credentials, or asserts installed Core/application acceptance.
func TestPrivatePHPRealPoolAndBoundCLI(t *testing.T) {
	if os.Getenv("PANEL_QA_PRIVATE_PHP_WORKFLOW") != "1" {
		t.Skip("explicit owned private PHP functional environment required")
	}
	host, _ := os.Hostname()
	binary, _ := os.Executable()
	if os.Geteuid() != 0 || host != "lima-panel-merged627-m333-debian12" || binary != "/var/lib/panel-m333-qa/m361-executor-tests" {
		t.Fatal("not the explicit private functional environment")
	}
	version, mode, stage := os.Getenv("PANEL_QA_PRIVATE_PHP_VERSION"), os.Getenv("PANEL_QA_PRIVATE_PHP_MODE"), os.Getenv("PANEL_QA_PRIVATE_PHP_STAGE")
	if version != "8.2.35" && version != "8.3.36" && version != "8.4.27" && version != "8.5.12" || mode != "ondemand" && mode != "dynamic" {
		t.Fatal("unknown fixed artifact or pool mode")
	}
	root := filepath.Join("/var/lib/panel-m333-qa/m361-private-PHP", version, mode)
	if stage != "prepare" && stage != "probe" {
		t.Fatal("unknown private stage")
	}
	if _, err := os.Lstat(filepath.Join(root, stage+".json")); !os.IsNotExist(err) {
		t.Fatal("original stage receipt already exists: inspect it instead of replaying", err)
	}
	var input struct {
		Site core.Site `json:"site"`
		UID  int       `json:"uid"`
		GID  int       `json:"gid"`
	}
	data, err := os.ReadFile(filepath.Join(root, "input.json"))
	if err != nil || json.Unmarshal(data, &input) != nil || input.Site.ID != "2e90ea86f6e2a6d005193daa8ba00f4c" || input.Site.PHPVersionID != "php-"+version || input.UID == 0 || input.GID == 0 {
		t.Fatal("fixed private site identity missing", err)
	}
	config, configErr := os.Stat(phpConfigRoot)
	private, privateErr := os.Stat(filepath.Join(root, "config"))
	siteDir := "/srv/panel/sites/" + input.Site.ID
	actualSite, actualErr := os.Stat(siteDir)
	privateSite, privateSiteErr := os.Stat(filepath.Join(root, "site"))
	if configErr != nil || privateErr != nil || !os.SameFile(config, private) || actualErr != nil || privateSiteErr != nil || !os.SameFile(actualSite, privateSite) {
		t.Fatal("original site/config paths were not replaced by the explicit private namespace")
	}
	account, err := user.Lookup(siteUser(input.Site.ID))
	if err != nil || account.Uid != strconv.Itoa(input.UID) || account.Gid != strconv.Itoa(input.GID) {
		t.Fatal("private test did not retain the actual non-root site account", err)
	}
	settings := input.Site.Settings.PHP
	if core.ValidatePHPSettings(settings) != nil || settings == nil || settings.MemoryMB != 64 || settings.MaxChildren != 1 || settings.ProcessManager != mode || len(settings.Extensions) != 0 {
		t.Fatal("unexpected private fixture resource/settings contract")
	}
	if _, err := LoadRuntime(input.Site.PHPVersionID); err != nil {
		t.Fatal("requires a fully installed real artifact", err)
	}
	input.Site.RuntimeInstanceID = core.PHPInstanceID(input.Site)
	proof := map[string]any{"version": version, "mode": mode, "stage": stage, "site_id": input.Site.ID, "actual_site_UID": input.UID, "pool_id": poolID(input.Site), "Core_or_installed_application_acceptance": false}
	switch stage {
	case "prepare":
		if err := os.MkdirAll(filepath.Join(phpConfigRoot, poolID(input.Site)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(phpConfigRoot, "bindings"), 0700); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(input.Site)
		if err := atomicWrite(filepath.Join(phpConfigRoot, "bindings", input.Site.ID+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := savePHPPoolManifest(input.Site); err != nil {
			t.Fatal(err)
		}
		if err := atomicWrite(filepath.Join(phpConfigRoot, poolID(input.Site), "fpm.conf"), []byte(phpPoolConfiguration(input.Site, siteDir)), 0640); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(siteDir, "public", "settings.php")
		if err := os.WriteFile(path, []byte(phpProbeScript(input.Site)), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, input.UID, input.GID); err != nil {
			t.Fatal(err)
		}
		proof["actual_product_render_and_pool_manifest"] = true
	case "probe":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := fastCGIProbe(ctx, poolSocket(input.Site), filepath.Join(siteDir, "public", "settings.php"), phpProbeExpected(input.Site)); err != nil {
			t.Fatal("actual FPM settings/version request failed", err)
		}
		marker := func(sapi string) string {
			return fmt.Sprintf("M361|%s|%s|%d|64M|PDO2|fileinfo|denied", version, sapi, input.UID)
		}
		if err := fastCGIProbe(ctx, poolSocket(input.Site), filepath.Join(siteDir, "public", "business.php"), marker("fpm-fcgi")); err != nil {
			t.Fatal("actual FPM PDO/fileinfo/site identity request failed", err)
		}
		cmd := exec.CommandContext(ctx, "/var/lib/panel-m333-qa/m360-root", "--site-cli", input.Site.ID, "--", "business.php")
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != marker("cli") {
			t.Fatal("actual Root bound CLI/PDO/fileinfo/site identity failed; private stderr withheld", err)
		}
		proof["actual_FPM_settings_probe"], proof["actual_FPM_dual_PDO_fileinfo_and_identity"], proof["actual_Root_bound_CLI_dual_PDO_fileinfo_and_identity"] = true, true, true
	default:
		t.Fatal("unknown private stage")
	}
	data, _ = json.MarshalIndent(proof, "", "  ")
	f, err := os.OpenFile(filepath.Join(root, stage+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("receipt exists: inspect original stage, never replay", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
