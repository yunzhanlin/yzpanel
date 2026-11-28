//go:build linux

package executor

import "strings"

const recoveryLegacyLogLine = `  log_format panel_site escape=json '{"time":"$time_iso8601","remote":"$remote_addr","method":"$request_method","path":"$panel_log_path","status":$status,"bytes":$body_bytes_sent,"seconds":$request_time}';`
const recoveryCurrentLogLine = `  log_format panel_site escape=json '{"time":"$time_iso8601","remote":"$remote_addr","method":"$request_method","path":"$panel_log_path","status":$status,"bytes":$body_bytes_sent,"seconds":$request_time,"agent":"$http_user_agent","referer":"$panel_log_referer"}';`
const recoveryCurrentRefererMap = `  map $http_referer $panel_log_referer { ~^(?<panel_referer_base>[^?]*) $panel_referer_base; default ''; }`

func recoveryManagedLogGeneration(source string) string {
	old := "\n" + recoveryLegacyLogLine + "\n"
	if strings.Count(source, old) != 1 || strings.Contains(source, "map $http_referer $panel_log_referer") || strings.Contains(source, recoveryCurrentLogLine) {
		return source
	}
	return strings.Replace(source, old, "\n"+recoveryCurrentLogLine+"\n"+recoveryCurrentRefererMap+"\n", 1)
}
