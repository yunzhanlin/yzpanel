package executor

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestWAFSharedBodyRulesKeepPolicyInChildAndOneCRS(t *testing.T) {
	source := "/opt/panel/app-modules/nginx-waf/engines/6b6ccd965ff50b0b8208b8a19ab814b1/source"
	shared, err := renderWAFSharedBodyRules(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, excluded := range []string{"SecTmpDir ", "SecRuleEngine ", "id:128020,", "id:128008,", "SecArgumentsLimit ", "SecRequestBodyJsonDepthLimit ", "SecRequestBodyLimit ", "SecRequestBodyNoFilesLimit "} {
		if strings.Contains(shared, excluded) {
			t.Fatal("shared rules select another site's policy", excluded)
		}
	}
	if strings.Count(shared, "/rules/*.conf\n") != 1 || !strings.Contains(shared, "SecAuditEngine Off\n") || !strings.Contains(shared, "SecXmlExternalEntity Off\n") {
		t.Fatal("fixed CRS/privacy controls lost")
	}
	fixture := struct {
		Shared string   `json:"shared"`
		Scopes []string `json:"scopes"`
	}{Shared: shared}
	for i := 0; i < 8; i++ {
		v := defaultWAFBodyPolicy()
		v.Mode = "block"
		v.BodyLimitKiB, v.NonFileLimitKiB, v.ArgumentLimit = 128, 128, 256
		switch i {
		case 1:
			v.Mode = "observe"
		case 2:
			v.Mode = "off"
		case 3:
			v.Threshold = 100
		case 4:
			v.BodyLimitKiB, v.NonFileLimitKiB = 64, 64
		case 5:
			v.JSONDepth = 4
		case 6:
			v.ArgumentLimit = 16
		case 7:
			v.Paranoia = 2
		}
		tmp := "/var/lib/panel-m333-qa/m378-native-memory-profile/new-mainpid-HUP-shared-CRS/body" + string(rune('0'+i))
		child, err := renderWAFBodyScopeRules(v, source, tmp)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"Include ", "SecUnicodeMapFile ", "SecRequestBodyAccess ", "SecResponseBodyAccess ", "SecAuditEngine "} {
			if strings.Contains(child, forbidden) {
				t.Fatal("child reparses shared rules or changes fixed privacy", forbidden)
			}
		}
		if !strings.Contains(child, "SecTmpDir "+tmp+"\n") || !strings.Contains(child, "id:128020,") || !strings.Contains(child, "id:128008,") {
			t.Fatal("child private directory or per-site limits missing")
		}
		fixture.Scopes = append(fixture.Scopes, child)
	}
	// Only an explicit owned QA run requests fixture text; ordinary checks
	// assert the contract above without emitting a filesystem or native action.
	if os.Getenv("PANEL_WAF_SHARED_QA_FIXTURE") == "m378" {
		b, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		t.Log("M378_SHARED_FIXTURE=" + string(b))
	}
}

func TestWAFSharedMigrationNativeFixturePreservesOriginalLimits(t *testing.T) {
	source := "/opt/panel/app-modules/nginx-waf/engines/6b6ccd965ff50b0b8208b8a19ab814b1/source"
	fixture := struct {
		Shared string   `json:"shared"`
		Legacy []string `json:"legacy"`
		Scopes []string `json:"scopes"`
	}{}
	var err error
	fixture.Shared, err = renderWAFSharedBodyRules(source)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		v := defaultWAFBodyPolicy()
		v.Mode, v.BodyLimitKiB, v.NonFileLimitKiB = "block", 128, 64
		tmp := "/var/lib/panel-m333-qa/m380-native-memory-profile/legacy-to-shared-CRS/body" + string(rune('0'+i))
		old, err := renderWAFBodyRules(v, source, tmp)
		if err != nil {
			t.Fatal(err)
		}
		next, err := renderWAFBodyScopeRules(v, source, tmp)
		if err != nil {
			t.Fatal(err)
		}
		for _, directive := range []string{"SecRuleEngine On\n", "SecTmpDir " + tmp + "\n", "SecRequestBodyLimit 131072\n", "SecRequestBodyNoFilesLimit 65536\n", "SecRequestBodyJsonDepthLimit 64\n", "SecArgumentsLimit 256\n"} {
			if !strings.Contains(old, directive) || !strings.Contains(next, directive) {
				t.Fatal("migration changed an original site's policy", directive)
			}
		}
		fixture.Legacy = append(fixture.Legacy, old)
		fixture.Scopes = append(fixture.Scopes, next)
	}
	if os.Getenv("PANEL_WAF_SHARED_QA_FIXTURE") == "m380" {
		b, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		t.Log("M380_SHARED_FIXTURE=" + string(b))
	}
}
