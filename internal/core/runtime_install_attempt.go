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
