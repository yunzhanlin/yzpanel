package executor

import "strings"

// php-fpm -v names the SAPI explicitly. A CLI binary, a nearby patch or a
// substring in diagnostics cannot establish the installed FPM's identity.
func runtimePHPFPMVersionMatches(output, version string) bool {
	if len(output) == 0 || len(output) > 64<<10 || strings.ContainsRune(output, 0) {
		return false
	}
	line, _, _ := strings.Cut(output, "\n")
	fields := strings.Fields(line)
	return len(fields) >= 3 && fields[0] == "PHP" && fields[1] == version && fields[2] == "(fpm-fcgi)"
}
