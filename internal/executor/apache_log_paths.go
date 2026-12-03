package executor

import (
	"regexp"
	"strings"
)

const legacyApacheSiteLogDirectory = "/var/log/apache2"
const privateApacheSiteLogDirectory = "/var/lib/panel-apache-logs"

var managedApacheSiteLogDirective = regexp.MustCompile(`(?m)^([ 	]*(?:ErrorLog|CustomLog) )/var/log/apache2/panel-`)

func apacheConfigurationLogDirectory(source string) string {
	if strings.Contains(source, "\nErrorLog "+privateApacheSiteLogDirectory+"/panel-error.log\n") {
		return privateApacheSiteLogDirectory
	}
	return legacyApacheSiteLogDirectory
}

func renderApacheSiteLogPaths(content, directory string) string {
	if directory == legacyApacheSiteLogDirectory {
		return content
	}
	return managedApacheSiteLogDirective.ReplaceAllString(content, "${1}"+directory+"/panel-")
}
