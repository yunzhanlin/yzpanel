//go:build linux

package executor

import (
	"local/panel/internal/core"
	"strings"
	"testing"
)

// A database name is a privilege pattern even inside backticks. In particular,
// m209_probe must never authorize m209Xprobe. Keep legacy detection distinct
// from a validated literal grant so the caller can narrow the old grant.
func TestMariaDBImportLiteralGrants(t *testing.T) {
	d := core.MariaDBDatabase{ID: strings.Repeat("a", 32), Name: "m209_probe", Username: "mdb_" + strings.Repeat("a", 20)}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		account := "`" + d.Username + "`@`" + host + "`"
		usage := "GRANT USAGE ON *.* TO " + account + " IDENTIFIED BY PASSWORD '*opaque'"
		literal := "GRANT ALL PRIVILEGES ON `m209\\_probe`.* TO " + account
		old := "GRANT ALL PRIVILEGES ON `m209_probe`.* TO " + account
		for _, c := range []struct {
			name, raw     string
			legacy, valid bool
		}{
			{"literal", usage + "\n" + literal, false, true},
			{"legacy_requires_narrowing", usage + "\n" + old, true, true},
			{"global_select", "GRANT SELECT ON *.* TO " + account + "\n" + literal, false, false},
			{"grant_option", usage + "\n" + literal + " WITH GRANT OPTION", false, false},
			{"sibling", usage + "\nGRANT ALL PRIVILEGES ON `sibling`.* TO " + account, false, false},
			{"extra_role", usage + "\n" + literal + "\nGRANT `admin_role` TO " + account, false, false},
			{"proxy", usage + "\n" + literal + "\nGRANT PROXY ON ''@'%' TO " + account, false, false},
			{"another_account", strings.ReplaceAll(usage+"\n"+literal, account, "`root`@`localhost`"), false, false},
			{"only_usage", usage, false, false},
			{"duplicate", usage + "\n" + literal + "\n" + literal, false, false},
			{"too_large", strings.Repeat("x", 17000), false, false},
		} {
			t.Run(host+"/"+c.name, func(t *testing.T) {
				legacy, e := validateMariaDBImportGrants(c.raw, d, host)
				if (e == nil) != c.valid || e == nil && legacy != c.legacy {
					t.Fatalf("incorrect privilege boundary: valid=%v legacy=%v", e == nil, legacy)
				}
			})
		}
	}
}
