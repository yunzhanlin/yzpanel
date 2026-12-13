package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"strings"
	"testing"
)

func TestPHPConfigurationChangesCandidateWithoutChangingLegacyHealth(t *testing.T) {
	site := core.Site{ID: core.ID(), Domain: "params.localhost", PHPVersionID: "php-8.4.25", Settings: core.DefaultSiteSettings(core.SiteSettings{})}
	before := siteHealthBody(site)
	legacy, _ := json.Marshal(struct {
		Settings core.SiteSettings
		PHP      string
	}{site.Settings, site.PHPVersionID})
	if before != "panel:"+site.ID+":"+core.Hash(string(legacy)) {
		t.Fatal("legacy health contract changed")
	}
	old := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
	if !strings.Contains(old, "pm.max_children = 3\n") || !strings.Contains(old, "php_admin_flag[display_errors] = off\n") {
		t.Fatal("legacy FPM defaults changed")
	}
	options := core.DefaultPHPSettings()
	options.MemoryMB = 256
	options.Timezone = "Asia/Shanghai"
	options.MaxChildren = 5
	options.BlockProcessFunctions = true
	site.Settings.PHP = &options
	configured := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
	for _, part := range []string{"-cfg-", "pm.max_children = 5\n", "php_admin_value[memory_limit] = 256M", "php_admin_value[date.timezone] = Asia/Shanghai"} {
		if !strings.Contains(configured, part) {
			t.Fatal("missing configured FPM directive", part)
		}
	}
	if siteHealthBody(site) == before {
		t.Fatal("PHP parameters do not alter ingress verification")
	}
	if !strings.Contains(phpProbeScript(site), "ini_get('memory_limit')") || !strings.Contains(phpProbeExpected(site), "|256M|60|2M|8M|Asia/Shanghai|0") {
		t.Fatal("candidate probe does not check configured values")
	}
	if !strings.Contains(configured, "php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec\n") ||
		!strings.Contains(phpProbeScript(site), "function_exists($name)") ||
		!strings.Contains(phpProbeExpected(site), "|Asia/Shanghai|0|1") {
		t.Fatal("the PHP worker must prove the configured functions are unavailable")
	}
}

func TestPHPNamedFunctionRestrictionsReachFPMAndItsProbe(t *testing.T) {
	options := core.DefaultPHPSettings()
	options.BlockProcessFunctions = true
	options.DisabledFunctions = []string{"phpinfo", "putenv", "exec"}
	site := core.Site{ID: core.ID(), Domain: "restricted.localhost", PHPVersionID: "php-8.4.25",
		Settings: core.DefaultSiteSettings(core.SiteSettings{PHP: &options})}
	config := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
	want := "php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,phpinfo,putenv\n"
	if !strings.Contains(config, want) || strings.Count(config, "php_admin_value[disable_functions]") != 1 {
		t.Fatal("FPM did not receive one combined function list", config)
	}
	if probe := phpProbeScript(site); !strings.Contains(probe, "'pcntl_exec','phpinfo','putenv'") {
		t.Fatal("the actual FPM readback did not cover the configured functions", probe)
	}
}

func TestPHPSessionRetentionStaysInTheSiteFPMConfiguration(t *testing.T) {
	site := core.Site{
		ID:           strings.Repeat("a", 32),
		PHPVersionID: "php-8.5.13",
	}
	dir := "/srv/panel/sites/" + site.ID
	settings := core.DefaultPHPSettings()
	site.Settings.PHP = &settings
	originalID := core.PHPInstanceID(site)
	originalConfig := phpPoolConfiguration(site, dir)
	if strings.Contains(originalConfig, "session.gc_maxlifetime") {
		t.Fatal("legacy pools should inherit the runtime value")
	}
	settings.SessionGCLifetime = 7200
	if err := core.ValidatePHPSettings(&settings); err != nil {
		t.Fatal(err)
	}
	configured := phpPoolConfiguration(site, dir)
	if !strings.Contains(configured, "php_admin_value[session.gc_maxlifetime] = 7200\n") ||
		!strings.Contains(configured, "php_admin_value[session.save_path] = "+dir+"/private\n") ||
		!strings.Contains(phpProbeScript(site), "ini_get('session.gc_maxlifetime')") ||
		!strings.Contains(phpProbeExpected(site), "|7200|") ||
		core.PHPInstanceID(site) == originalID {
		t.Fatal("the site pool or the real FPM probe is missing the saved lifetime", configured)
	}
	for _, value := range core.PHPIniValues(&settings) {
		if value[0] == "session.gc_maxlifetime" {
			t.Fatal("file collection must stay in the FPM pool with its private session path")
		}
	}
	settings.SessionGCLifetime = 0
	if core.PHPInstanceID(site) != originalID || phpPoolConfiguration(site, dir) != originalConfig {
		t.Fatal("clearing the lifetime should restore the original pool")
	}
	for _, value := range []int{-1, 2592001} {
		settings.SessionGCLifetime = value
		if core.ValidatePHPSettings(&settings) == nil {
			t.Fatal("accepted an out-of-range cleanup threshold", value)
		}
	}
}

func TestPHPRequestLimitsApplyOnlyToTheSelectedFPMInstance(t *testing.T) {
	site := core.Site{ID: strings.Repeat("b", 32), PHPVersionID: "php-8.5.13"}
	settings := core.DefaultPHPSettings()
	site.Settings.PHP = &settings
	dir := "/srv/panel/sites/" + site.ID
	originalID, originalConfig := core.PHPInstanceID(site), phpPoolConfiguration(site, dir)

	timeLimit, variables, uploads := 0, 7, 2
	settings.MaxInputTimeSeconds, settings.MaxInputVariables, settings.MaxFileUploads = &timeLimit, &variables, &uploads
	if err := core.ValidatePHPSettings(&settings); err != nil {
		t.Fatal(err)
	}
	config, probe := phpPoolConfiguration(site, dir), phpProbeScript(site)
	for name, value := range map[string]string{"max_input_time": "0", "max_input_vars": "7", "max_file_uploads": "2"} {
		if !strings.Contains(config, "php_admin_value["+name+"] = "+value+"\n") ||
			!strings.Contains(probe, "ini_get('"+name+"')") {
			t.Fatal("configuration and actual FPM probe do not agree", name)
		}
		for _, setting := range core.PHPIniValues(&settings) {
			if setting[0] == name {
				t.Fatal("FPM request settings reached the site CLI", name)
			}
		}
	}
	if !strings.Contains(phpProbeExpected(site), "|0|7|2|") || core.PHPInstanceID(site) == originalID {
		t.Fatal("the real PHP FPM request probe lost its explicit limits")
	}
	timeLimit = -2
	if core.ValidatePHPSettings(&settings) == nil {
		t.Fatal("accepted an invalid FPM request timeout")
	}
	timeLimit, variables = -1, 0
	if core.ValidatePHPSettings(&settings) == nil {
		t.Fatal("accepted zero FPM input variables")
	}
	variables, uploads = 100000, 1025
	if core.ValidatePHPSettings(&settings) == nil {
		t.Fatal("accepted an invalid upload count")
	}
	settings.MaxInputTimeSeconds, settings.MaxInputVariables, settings.MaxFileUploads = nil, nil, nil
	if core.PHPInstanceID(site) != originalID || phpPoolConfiguration(site, dir) != originalConfig {
		t.Fatal("clearing limits did not restore byte-compatible pool settings")
	}
}

func TestPHPURLStreamRestrictionsAreScopedToTheVerifiedFPMPool(t *testing.T) {
	protected := core.DefaultPHPSettings()
	enabled := true
	protected.BlockURLStreams = &enabled
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.5.13", Settings: core.SiteSettings{PHP: &protected}}
	fpm := phpPoolConfiguration(site, "/srv/panel/sites/fixture")
	for _, directive := range []string{"allow_url_fopen", "allow_url_include"} {
		if !strings.Contains(fpm, "php_admin_value["+directive+"] = 0\n") ||
			!strings.Contains(phpProbeScript(site), "ini_get('"+directive+"')") {
			t.Fatalf("missing actual FPM restriction or readback for %s", directive)
		}
		for _, pair := range core.PHPIniValues(&protected) {
			if pair[0] == directive {
				t.Fatalf("the site pool directive leaked into shared CLI defaults: %s", directive)
			}
		}
	}
	protected.BlockURLStreams = nil
	if report := phpPoolConfiguration(site, "/srv/panel/sites/fixture"); strings.Contains(report, "allow_url_") {
		t.Fatal("existing sites lost their inherited PHP stream options")
	}
}

func TestPHPSessionCookiePolicyUsesVerifiedFPMOnly(t *testing.T) {
	settings := core.DefaultPHPSettings()
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.5.13", Settings: core.SiteSettings{PHP: &settings}}
	dir := "/srv/panel/sites/" + site.ID
	original := phpPoolConfiguration(site, dir)
	settings.SessionCookies = &core.PHPSessionCookies{HTTPOnly: "on", Secure: "off", SameSite: "Lax", StrictMode: "on"}
	config, probe := phpPoolConfiguration(site, dir), phpProbeScript(site)
	for name, val := range map[string]string{
		"session.cookie_httponly": "1",
		"session.cookie_secure":   "0",
		"session.use_strict_mode": "1",
		"session.cookie_samesite": "Lax",
	} {
		if !strings.Contains(config, "php_admin_value["+name+"] = "+val+"\n") ||
			!strings.Contains(probe, "ini_get('"+name+"')") {
			t.Fatalf("missing directive or readback for %s", name)
		}
		for _, value := range core.PHPIniValues(&settings) {
			if value[0] == name {
				t.Fatalf("FPM cookie setting %s leaked into the CLI", name)
			}
		}
	}
	if !strings.Contains(phpProbeExpected(site), "|1|0|1|Lax|") ||
		!strings.Contains(config, "php_admin_value[session.save_path] = "+dir+"/private\n") {
		t.Fatal("the pool probe or original session storage did not survive")
	}
	settings.SessionCookies = &core.PHPSessionCookies{Secure: "on", SameSite: "None"}
	if !strings.Contains(phpPoolConfiguration(site, dir), `php_admin_value[session.cookie_samesite] = "None"`+"\n") ||
		!strings.Contains(phpProbeExpected(site), "|1|None|") {
		t.Fatal("SameSite=None must survive the INI scanner as a literal")
	}
	settings.SessionCookies = &core.PHPSessionCookies{}
	site.Settings = core.DefaultSiteSettings(site.Settings)
	if phpPoolConfiguration(site, dir) != original {
		t.Fatal("cleared cookie options did not restore inherited pool settings")
	}
}

func TestFPMStatusOptIn(t *testing.T) {
	settings := core.DefaultPHPSettings()
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.2.36", Settings: core.DefaultSiteSettings(core.SiteSettings{PHP: &settings})}
	dir := "/srv/panel/sites/" + site.ID
	old := phpPoolConfiguration(site, dir)
	id := core.PHPInstanceID(site)
	if strings.Contains(old, "pm.status") {
		t.Fatal("legacy listener changed")
	}
	settings.FPMStatus = true
	if err := core.ValidateSiteSettings(site.Settings, "status.example.test", site.PHPVersionID); err != nil {
		t.Fatal(err)
	}
	if core.ValidateSiteSettings(site.Settings, "status.example.test", "php-7.4.33") == nil {
		t.Fatal("unsupported release allowed")
	}
	conf := phpPoolConfiguration(site, dir)
	path := fpmStatusDir(core.PHPInstanceID(site)) + "/fpm.sock"
	if id == core.PHPInstanceID(site) || len(path) > 107 || !strings.Contains(conf, "pm.status_listen = "+path+"\n") || strings.Contains(conf, "request_slowlog_timeout") {
		t.Fatal("invalid independent status configuration")
	}
	settings.FPMStatus = false
	if core.PHPInstanceID(site) != id || phpPoolConfiguration(site, dir) != old {
		t.Fatal("old settings were not restored")
	}
}
