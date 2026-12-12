//go:build linux

package executor

import (
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestOpenLiteSpeedVhostLogRollingChangesOnlyAnExplicitSiteDirective(t *testing.T) {
	root := "/var/www/vhosts/example"
	original := "errorlog $VH_ROOT/logs/error.log {\r\n  useServer 1\r\n  rollingSize 20M\r\n}\r\n" +
		"accesslog $VH_ROOT/logs/access.log {\r\n  useServer 0\r\n\trollingSize\t10M # retain this comment\r\n" +
		"  keepDays 30\r\n  compressArchive 1\r\n}\r\n"
	next := core.OpenLiteSpeedLogRolling{Kind: "access", Size: "2M"}
	changed, before, after, err := renderOpenLiteSpeedLogRolling(original, root, next)
	if err != nil || before.Kind != "access" || before.Size != "10M" || after.Size != "2M" ||
		before.KeepDays == nil || *before.KeepDays != 30 || after.CompressArchive == nil || !*after.CompressArchive ||
		changed != strings.Replace(original, "10M #", "2M #", 1) {
		t.Fatal(changed, before, err)
	}
	restored, _, _, err := renderOpenLiteSpeedLogRolling(changed, root, before)
	if err != nil || restored != original {
		t.Fatal("restoring the prior value must produce the original complete configuration", err)
	}
	for _, raw := range []string{
		strings.Replace(original, "useServer 0", "useServer 1", 1),
		strings.Replace(original, "$VH_ROOT/logs/access.log", "$SERVER_ROOT/logs/access.log", 1),
		strings.Replace(original, "  keepDays", "  rollingSize 20M\r\n  keepDays", 1),
		original + "include other.conf\n",
	} {
		if _, _, _, err := renderOpenLiteSpeedLogRolling(raw, root, next); err == nil {
			t.Fatal("accepted inherited, ambiguous, or unverifiable log configuration")
		}
	}
	for _, size := range []string{"00", "999K", "2G", "2M # wrong"} {
		if _, _, _, err := renderOpenLiteSpeedLogRolling(original, root, core.OpenLiteSpeedLogRolling{Kind: "access", Size: size}); err == nil {
			t.Fatal("accepted an unsupported rolling size", size)
		}
	}
}

func TestOpenLiteSpeedVhostLogRetainsOtherSettingsAndSupportsDisabledRotation(t *testing.T) {
	root := "/var/www/vhosts/example"
	raw := "accesslog $VH_ROOT/logs/access.log {\n  rollingSize 10M\n  useServer 0\n  keepDays 30 # original\n  compressArchive 0\n}\n"
	neverExpire, compress := 0, true
	change := core.OpenLiteSpeedLogRolling{Kind: "access", Size: "0", KeepDays: &neverExpire, CompressArchive: &compress}
	got, original, applied, err := renderOpenLiteSpeedLogRolling(raw, root, change)
	if err != nil || !change.Matches(applied) || !strings.Contains(got, "  keepDays 0 # original\n  compressArchive 1\n") {
		t.Fatal(got, applied, err)
	}
	restored, _, _, err := renderOpenLiteSpeedLogRolling(got, root, original)
	if err != nil || restored != raw {
		t.Fatal("original exact log policy was not restored", err)
	}
	for _, invalid := range []string{strings.Replace(raw, "  keepDays 30 # original\n", "", 1),
		strings.Replace(raw, "  keepDays 30 # original\n", "  keepDays 30\n  keepDays 20\n", 1)} {
		if _, _, _, err := renderOpenLiteSpeedLogRolling(invalid, root, change); err == nil {
			t.Fatal("accepted a proposed change to a missing or ambiguous retention directive")
		}
	}
}
