package executor

import (
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"strings"
)

// CLI and scheduled processes keep their own session configuration. The FPM
// pool uses the existing per-site private save path when collecting old files.
func phpFPMIniValues(settings *core.PHPSettings) [][2]string {
	values := core.PHPIniValues(settings)
	if settings == nil {
		return values
	}
	if settings.BlockURLStreams != nil && *settings.BlockURLStreams {
		values = append(values, [2]string{"allow_url_fopen", "0"}, [2]string{"allow_url_include", "0"})
	}
	if cookies := settings.SessionCookies; cookies != nil {
		for _, setting := range [][2]string{
			{"session.cookie_httponly", cookies.HTTPOnly},
			{"session.cookie_secure", cookies.Secure},
			{"session.use_strict_mode", cookies.StrictMode},
		} {
			switch setting[1] {
			case "on":
				values = append(values, [2]string{setting[0], "1"})
			case "off":
				values = append(values, [2]string{setting[0], "0"})
			}
		}
		if cookies.SameSite != "" {
			values = append(values, [2]string{"session.cookie_samesite", cookies.SameSite})
		}
	}
	if core.PHPSessionRedisInstance(settings) != "" {
		// With a zero PHP execution limit phpredis otherwise creates a lock
		// without an expiry. An expired lock also triggers ownership checks
		// before phpredis will let a slow request save session data.
		lockSeconds := max(60, settings.MaxExecutionSeconds+5)
		values = append(values,
			[2]string{"session.save_handler", "redis"},
			[2]string{"redis.session.locking_enabled", "1"},
			[2]string{"redis.session.lock_expire", fmt.Sprint(lockSeconds)},
			[2]string{"redis.session.lock_retries", "100"},
			[2]string{"redis.session.lock_wait_time", "20000"},
		)
	}
	if settings.SessionGCLifetime > 0 {
		values = append(values, [2]string{"session.gc_maxlifetime", fmt.Sprint(settings.SessionGCLifetime)})
	}
	for _, setting := range []struct {
		name  string
		value *int
	}{
		{"max_input_time", settings.MaxInputTimeSeconds},
		{"max_input_vars", settings.MaxInputVariables},
		{"max_file_uploads", settings.MaxFileUploads},
	} {
		if setting.value != nil {
			values = append(values, [2]string{setting.name, fmt.Sprint(*setting.value)})
		}
	}
	return values
}

func phpProbeScript(site core.Site) string {
	code := "<?php header('Content-Type: text/plain');"
	if core.PHPSessionRedisInstance(site.Settings.PHP) != "" {
		code += " $sessionOK = @session_start(['use_cookies' => 0, 'cache_limiter' => '']);"
		code += " if ($sessionOK) { $sessionOK = @session_destroy(); }"
	}
	code += " echo PHP_VERSION;"
	for _, pair := range phpFPMIniValues(site.Settings.PHP) {
		switch pair[0] {
		case "display_errors", "allow_url_fopen", "allow_url_include",
			"session.cookie_httponly", "session.cookie_secure", "session.use_strict_mode":
			code += " echo '|', filter_var(ini_get('" + pair[0] + "'), FILTER_VALIDATE_BOOL) ? '1' : '0';"
		case "disable_functions":
			required := strings.ReplaceAll(pair[1], ",", "','")
			code += " $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));"
			code += " $protected = true; foreach (array('" + required + "') as $name) {"
			code += " if (function_exists($name) || !in_array($name, $disabled, true)) { $protected = false; break; } }"
			code += " echo '|', $protected ? '1' : '0';"
		default:
			code += " echo '|', ini_get('" + pair[0] + "');"
		}
	}
	if core.PHPSessionRedisInstance(site.Settings.PHP) != "" {
		code += " echo '|', $sessionOK ? '1' : '0';"
	}
	if r, ok := runtimecatalog.Find(site.PHPVersionID); ok && phpSessionProgressGuarded(r) {
		code += " echo '|', filter_var(ini_get('session.upload_progress.enabled'), FILTER_VALIDATE_BOOL) ? '1' : '0';"
	}
	if site.Settings.PHP != nil {
		for _, id := range site.Settings.PHP.Extensions {
			ext, _ := runtimecatalog.FindExtension(id)
			code += " echo '|', phpversion('" + ext.Name + "');"
		}
	}
	return code
}
func phpProbeExpected(site core.Site) string {
	expected := phpVersion(site.PHPVersionID)
	for _, pair := range phpFPMIniValues(site.Settings.PHP) {
		value := pair[1]
		if pair[0] == "disable_functions" {
			value = "1"
		}
		expected += "|" + value
	}
	if core.PHPSessionRedisInstance(site.Settings.PHP) != "" {
		expected += "|1"
	}
	if r, ok := runtimecatalog.Find(site.PHPVersionID); ok && phpSessionProgressGuarded(r) {
		expected += "|0"
	}
	if site.Settings.PHP != nil {
		for _, id := range site.Settings.PHP.Extensions {
			ext, _ := runtimecatalog.FindExtension(id)
			expected += "|" + ext.Version
		}
	}
	return expected
}

const phpSlowLogRoot = "/var/lib/panel-executor/php-slow"

const fpmStatusURI = "/yzpanel-fpm-status"

func fpmStatusDir(instance string) string {
	return "/run/panel-php-" + instance + "/metrics"
}

func phpPoolConfiguration(site core.Site, dir string) string {
	// The unset form stays byte-for-byte compatible with existing pools.
	settings := core.DefaultPHPSettings()
	if site.Settings.PHP != nil {
		settings = *site.Settings.PHP
	}
	manager := fmt.Sprintf("pm = ondemand\npm.max_children = %d\npm.process_idle_timeout = 10s\n", settings.MaxChildren)
	if settings.ProcessManager == "dynamic" {
		// Use one warm worker by default, including when max_children is one.
		// Site-specific spare limits remain within the configured concurrency.
		spare := core.PHPDynamicSpareSettings{StartServers: 1, MinSpareServers: 1, MaxSpareServers: 1}
		if settings.DynamicSpare != nil {
			spare = *settings.DynamicSpare
		}
		manager = fmt.Sprintf("pm = dynamic\npm.max_children = %d\npm.start_servers = %d\npm.min_spare_servers = %d\npm.max_spare_servers = %d\n",
			settings.MaxChildren, spare.StartServers, spare.MinSpareServers, spare.MaxSpareServers)
	}
	openBasedir := dir + "/public:" + dir + "/private:/tmp"
	sessionPath := dir + "/private"
	if redis := core.PHPSessionRedisInstance(site.Settings.PHP); core.ValidID(redis) {
		socketDir := "/run/panel-redis-" + redis
		openBasedir += ":" + socketDir
		sessionPath = fmt.Sprintf("%q", "unix://"+socketDir+"/admin.sock?timeout=1&read_timeout=2")
	}
	pool := fmt.Sprintf("[global]\nerror_log = syslog\nsyslog.ident = panel-php\ndaemonize = no\n[site]\nuser = ps%s\ngroup = ps%s\nlisten = /run/panel-php-%s/fpm.sock\nlisten.owner = www-data\nlisten.group = www-data\nlisten.mode = 0660\n%spm.max_requests = %d\nclear_env = yes\ncatch_workers_output = yes\nsecurity.limit_extensions = .php\nchdir = %s/public\nphp_admin_value[open_basedir] = %s\nphp_admin_value[session.save_path] = %s\nphp_admin_flag[log_errors] = on\nphp_admin_flag[display_errors] = off\n", site.ID[:24], site.ID[:24], core.PHPInstanceID(site), manager, settings.MaxRequests, dir, openBasedir, sessionPath)
	if site.Settings.PHP != nil {
		pool = strings.TrimSuffix(pool, "php_admin_flag[display_errors] = off\n")
		for _, pair := range phpFPMIniValues(site.Settings.PHP) {
			value := pair[1]
			if pair[0] == "session.cookie_samesite" && value == "None" {
				// PHP's INI scanner treats unquoted None as a false value.
				value = `"None"`
			}
			pool += fmt.Sprintf("php_admin_value[%s] = %s\n", pair[0], value)
		}
	}
	if site.Settings.PHP != nil && len(site.Settings.PHP.Extensions) > 0 {
		pool += "; startup extensions: " + strings.Join(site.Settings.PHP.Extensions, ", ") + "\n"
	}
	if settings.FPMStatus {
		pool += "pm.status_path = " + fpmStatusURI + "\npm.status_listen = " + fpmStatusDir(core.PHPInstanceID(site)) + "/fpm.sock\n"
	}
	if settings.SlowLogSeconds > 0 {
		pool += fmt.Sprintf("request_slowlog_timeout = %ds\nrequest_slowlog_trace_depth = 12\nslowlog = %s/%s.log\n", settings.SlowLogSeconds, phpSlowLogRoot, site.ID)
	}
	return pool
}

func phpSessionProgressGuarded(r runtimecatalog.Release) bool {
	return r.Family == "php" && strings.HasPrefix(r.Version, "8.")
}
