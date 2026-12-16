package executor

import (
	"local/panel/internal/core"
	"slices"
	"strings"
	"testing"
)

func TestLegacyExtensionIdentity(t *testing.T) {
	for _, template := range []string{"php-legacy-80-bullseye-compat2", "php-legacy-80-bullseye-compat3", "php-legacy-81-bookworm-compat2", "php-legacy-81-bookworm-compat3"} {
		m := composeMetadata{TemplateID: template, HostPort: 21340}
		modules := core.LegacyExtensionOptions(template)
		for mask := 0; mask < 1<<len(modules); mask++ {
			var requested []string
			for i, k := range modules {
				if mask&(1<<i) != 0 {
					requested = append(requested, k)
				}
			}
			src, cmd, e := legacyExtensionSource(m, requested)
			if e != nil {
				t.Fatal(e)
			}
			got, actual, ok := identifyLegacySource(m, []byte(src))
			if !ok || !slices.Equal(got, requested) || actual != cmd {
				t.Fatal("selection mismatch", mask)
			}
			if _, _, ok = identifyLegacySource(m, []byte(src+"\n")); ok {
				t.Fatal("foreign changes accepted")
			}
			if mask == 0 {
				orig, _ := core.LegacyPHPTemplate(template, m.HostPort)
				if src != orig || cmd != core.LegacyPHPBootstrap {
					t.Fatal("default changed")
				}
			} else if !strings.Contains(src, extensionMount) || !strings.Contains(cmd, "--no-same-owner") {
				t.Fatal("missing mount or extraction policy")
			}
		}
	}
	for _, bad := range [][]string{{"shmop", "shmop"}, {"foreign"}, {"gettext"}, {"sysvsem", "shmop"}} {
		if _, err := legacyExtensionScript("php-legacy-80-bullseye-compat3", bad); err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
}
