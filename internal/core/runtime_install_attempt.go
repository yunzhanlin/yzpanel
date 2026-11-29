package core

import (
	"encoding/json"
	"errors"
)

type nativeInstallAttempt struct {
	ID    string `json:"native_attempt,omitempty"`
	Retry bool   `json:"native_retry,omitempty"`
}

// Only queue creation or an explicit RetryRuntime transaction issues a new
// identity. Worker restarts and response loss reuse the stored identity.
func newNativeInstallAttempt(raw string, retry bool) (string, error) {
	var payload map[string]json.RawMessage
	if len(raw) > 65536 || json.Unmarshal([]byte(raw), &payload) != nil || payload == nil {
		return "", errors.New("安装任务参数不可核实，未覆盖原请求")
	}
	payload["native_attempt"], _ = json.Marshal(ID())
	payload["native_retry"], _ = json.Marshal(retry)
	encoded, err := json.Marshal(payload)
	return string(encoded), err
}

func readNativeInstallAttempt(raw string) (nativeInstallAttempt, error) {
	var attempt nativeInstallAttempt
	var object map[string]json.RawMessage
	if len(raw) > 65536 || json.Unmarshal([]byte(raw), &object) != nil || object == nil || json.Unmarshal([]byte(raw), &attempt) != nil || attempt.ID != "" && !ValidID(attempt.ID) || attempt.Retry && attempt.ID == "" {
		return attempt, errors.New("安装尝试身份无效，未提交构建")
	}
	return attempt, nil
}

// A retained upgrade proof accepts only the historical canonical intent or
// that same intent with the paired durable attempt fields issued by Core.
// The complete original bytes are still bound in the evidence digest.
func validRuntimeInstallProofPayload(raw, base string) bool {
	if raw == base {
		return true
	}
	var expected, object map[string]json.RawMessage
	if json.Unmarshal([]byte(base), &expected) != nil || expected == nil {
		return false
	}
	fields := make([]string, 0, len(expected)+2)
	for key := range expected {
		fields = append(fields, key)
	}
	fields = append(fields, "native_attempt", "native_retry")
	if !hardeningObjectJSONShape([]byte(raw), fields) || json.Unmarshal([]byte(raw), &object) != nil {
		return false
	}
	canonical, err := json.Marshal(object)
	if err != nil || string(canonical) != raw {
		return false
	}
	var id string
	var retry bool
	if json.Unmarshal(object["native_attempt"], &id) != nil || !ValidID(id) || string(object["native_retry"]) != "false" && string(object["native_retry"]) != "true" || json.Unmarshal(object["native_retry"], &retry) != nil {
		return false
	}
	delete(object, "native_attempt")
	delete(object, "native_retry")
	normalized, err := json.Marshal(object)
	want, wantErr := json.Marshal(expected)
	return err == nil && wantErr == nil && string(normalized) == string(want)
}
