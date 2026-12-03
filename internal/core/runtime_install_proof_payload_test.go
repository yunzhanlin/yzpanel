package core

import (
	"encoding/json"
	"testing"
)

func TestRuntimeInstallProofPayloadRetainsOnlyClosedCanonicalAttempt(t *testing.T) {
	for _, base := range []string{`{}`, `{"extension_id":"redis-6.3.0"}`} {
		if !validRuntimeInstallProofPayload(base, base) {
			t.Fatal("historical canonical intent rejected")
		}
		for _, retry := range []bool{false, true} {
			raw, err := newNativeInstallAttempt(base, retry)
			if err != nil || !validRuntimeInstallProofPayload(raw, base) {
				t.Fatal("durable attempt lost", err)
			}
			var m map[string]any
			json.Unmarshal([]byte(raw), &m)
			for _, field := range []string{"source", "native_attempt", "native_retry"} {
				changed := map[string]any{}
				for k, v := range m {
					changed[k] = v
				}
				changed[field] = "foreign"
				b, _ := json.Marshal(changed)
				if validRuntimeInstallProofPayload(string(b), base) {
					t.Fatal("foreign authority accepted", field)
				}
			}
			if validRuntimeInstallProofPayload(" "+raw, base) {
				t.Fatal("noncanonical payload accepted")
			}
			if validRuntimeInstallProofPayload(raw[:len(raw)-1]+`,"native_retry":true}`, base) {
				t.Fatal("duplicate field accepted")
			}
		}
	}
	for _, raw := range []string{`null`, `[]`, `{"native_retry":false}`, `{"native_attempt":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, `{"native_attempt":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","native_retry":null}`} {
		if validRuntimeInstallProofPayload(raw, `{}`) {
			t.Fatal("incomplete proof accepted", raw)
		}
	}
}
