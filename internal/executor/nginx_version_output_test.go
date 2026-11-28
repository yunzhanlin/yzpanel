package executor

import (
	"local/panel/internal/runtimecatalog"
	"strings"
	"testing"
)

func TestNginxRuntimePackageRequiresExactProgramAndModuleTokens(t *testing.T) {
	r, ok := runtimecatalog.Find("nginx-1.30.6")
	if !ok {
		t.Fatal("fixed source missing")
	}
	flags := nginxConfigureFlags(r)
	actual := "nginx version: nginx/1.30.6\nbuilt by gcc 12.2.0\nbuilt with OpenSSL 3.0\nconfigure arguments: " + strings.Join(flags, " ") + "\n"
	if !nginxVersionAndFlagsMatch(actual, r.Version, flags) {
		t.Fatal("actual-format output rejected")
	}
	for name, output := range map[string]string{
		"longer-version":     strings.Replace(actual, "nginx/1.30.6", "nginx/1.30.60", 1),
		"suffixed-version":   strings.Replace(actual, "nginx/1.30.6", "nginx/1.30.6-dev", 1),
		"version-only-later": strings.Replace(actual, "nginx/1.30.6", "nginx/1.30.4", 1) + "nginx/1.30.6\n",
		"flag-prefix":        strings.Replace(actual, "--with-http_ssl_module", "--with-http_ssl_module_other", 1),
		"missing-flag":       strings.Replace(actual, "--with-compat", "", 1),
		"outside-arguments":  strings.Replace(actual, "--with-stream_ssl_module", "", 1) + "\nnot configure arguments --with-stream_ssl_module",
		"missing-arguments":  "nginx version: nginx/1.30.6\n",
	} {
		t.Run(name, func(t *testing.T) {
			if nginxVersionAndFlagsMatch(output, r.Version, flags) {
				t.Fatal("unverified program satisfied package identity")
			}
		})
	}
}
