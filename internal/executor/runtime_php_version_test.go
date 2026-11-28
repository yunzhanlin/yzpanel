package executor

import (
	"strings"
	"testing"
)

func TestRuntimePHPFPMVersionRequiresExactFirstLineSAPIAndPatch(t *testing.T) {
	for _, version := range []string{"8.2.33", "8.2.35", "8.3.36", "8.4.27", "8.5.12"} {
		for _, output := range []string{"PHP " + version + " (fpm-fcgi) (built: Oct 27 2026 10:00:00) (NTS)\nCopyright", "PHP " + version + " (fpm-fcgi)"} {
			if !runtimePHPFPMVersionMatches(output, version) {
				t.Fatal("actual FPM version format refused", output)
			}
		}
		for _, output := range []string{"", "PHP " + version + "0 (fpm-fcgi)", "PHP " + version + "-dev (fpm-fcgi)", "PHP " + version + " (cli)", "PHP " + version + " (cgi-fcgi)", "PHP 8.1.1 (fpm-fcgi)\nPHP " + version + " (fpm-fcgi)", "warning: PHP " + version + " (fpm-fcgi)", "\nPHP " + version + " (fpm-fcgi)", "PHP " + version + " (fpm-fcgi)\x00", "PHP " + version + " (fpm-fcgi)\n" + strings.Repeat("x", 64<<10)} {
			if runtimePHPFPMVersionMatches(output, version) {
				t.Fatal("foreign CLI, diagnostic, or unreviewed patch treated as FPM", output[:min(len(output), 100)])
			}
		}
	}
}
