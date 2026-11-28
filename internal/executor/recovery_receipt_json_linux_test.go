//go:build linux

package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryReceiptAllowsOwnNullBytesButRejectsAmbiguousJSON(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private root recovery receipt")
	}
	p := filepath.Join(t.TempDir(), "native-policy-recovery.json")
	want := recoveryNativeWAFJournal{Format: "panel-native-waf-policy-recovery-v1", Changes: []wafConfigChange{{Path: "/etc/panel/waf/http.d/10-panel-waf.conf", NextExists: true, NextMode: 0640, NextData: []byte("policy"), NextOwner: &fileOwner{UID: 0, GID: 0}}}}
	raw, e := json.Marshal(want)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	var got recoveryNativeWAFJournal
	if e = readRecoveryStrictJSON(p, 128<<10, &got); e != nil || len(got.Changes) != 1 || got.Changes[0].OldOwner != nil || got.Changes[0].OldData != nil {
		t.Fatal("own optional fields rejected", e)
	}
	for _, bad := range []string{`{"format":"one","format":"two"}`, `{"format":"one","foreign":null}`, `{} {}`, `{"changes": [}`} {
		if e = os.WriteFile(p, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if e = readRecoveryStrictJSON(p, 128<<10, &got); e == nil {
			t.Fatal("ambiguous recovery receipt accepted")
		}
	}
	if validateWAFRotationJSONShape([]byte(`{"null":null}`)) == nil {
		t.Fatal("rotation contract now accepts null")
	}
	if validatePrivateJSONShape([]byte(`{"null":null}`), true) != nil {
		t.Fatal("recovery optional null rejected")
	}
}
