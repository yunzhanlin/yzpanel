//go:build linux

package executor

import (
	"os"
	"strings"
	"testing"
)

func TestRecoveryOwnedLogGenerationPreservesNativeAndCustomConfiguration(t *testing.T) {
	source := "# native loader\nevents {}\nhttp {\n" + recoveryLegacyLogLine + "\n  include /etc/panel/sites-enabled/*.conf;\n}\n"
	want := strings.Replace(source, recoveryLegacyLogLine, recoveryCurrentLogLine+"\n"+recoveryCurrentRefererMap, 1)
	if got := recoveryManagedLogGeneration(source); got != want || recoveryManagedLogGeneration(got) != got {
		t.Fatal("managed log upgrade or replay differs")
	}
	foreign := strings.Replace(source, "$panel_log_path", "$request_uri", 1)
	if recoveryManagedLogGeneration(foreign) != foreign {
		t.Fatal("custom log format rewritten")
	}
	v, engine, sites := nativePolicySourceFixture(t, "block")
	main := string(v.files["etc/nginx/nginx.conf"])
	main = strings.Replace(main, "http {\n", "http {\n"+recoveryLegacyLogLine+"\n", 1)
	v.files["etc/nginx/nginx.conf"] = []byte(main)
	p, e := buildRecoveryNativeWAFPlan(v, engine, sites)
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range p.Changes {
		if c.Path == "/etc/nginx/nginx.conf" {
			if !strings.Contains(string(c.OldData), recoveryCurrentRefererMap) || !strings.Contains(string(c.NextData), wafBodyLoaderBegin) {
				t.Fatal("native plan did not retain current logs and native loader")
			}
		}
	}
}

func TestRecoveryNativeCompletionComparesSourceBytesAndBoundOwners(t *testing.T) {
	want := wafConfigChange{Path: "/etc/panel/waf/http.d/10-panel-waf.conf", NextExists: true, NextMode: os.FileMode(0640), NextData: []byte("source policy")}
	got := want
	got.NextOwner = &fileOwner{UID: 0, GID: 0}
	if !recoveryWAFSourceChangeMatches(want, got) {
		t.Fatal("normal publication owner rejected")
	}
	got.NextData = []byte("foreign")
	if recoveryWAFSourceChangeMatches(want, got) {
		t.Fatal("different source bytes accepted")
	}
	got = want
	got.NextOwner = &fileOwner{UID: 999, GID: 994}
	if recoveryWAFSourceChangeMatches(want, got) {
		t.Fatal("foreign publication owner accepted")
	}
}
