package core

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Keep the application request ledger and the programme's signed-package /
// native-attempt envelope compatible without discarding unknown authority.
// Callers still verify the exact actor, package, job, key and original digest.
func parseSoftwareActionEnvelope(raw, target, action string) (softwareActionPayload, error) {
	var out softwareActionPayload
	bad := errors.New("原软件请求字段、签名或尝试身份不完整；未重新提交")
	if len(raw) > wafApplyPayloadMax {
		return out, bad
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil || fields == nil {
		return out, bad
	}
	keys := []string{"settings", "version"}
	for _, key := range []string{"signed_security", "verify_waf_only", "native_attempt", "native_retry", "intrusion_dispatch"} {
		if _, ok := fields[key]; ok {
			keys = append(keys, key)
		}
	}
	if !hardeningObjectJSONShape([]byte(raw), keys) || string(fields["version"]) == "null" || json.Unmarshal([]byte(raw), &out) != nil {
		return out, bad
	}
	canonical := map[string]any{"settings": out.Settings, "version": out.Version}
	if value, ok := fields["signed_security"]; ok {
		if out.Package == nil || !out.Package.valid(target) || (action != "install" && action != "update") {
			return out, bad
		}
		packageKeys := []string{"app_id", "sha256"}
		if out.Package.ActorID != "" || out.Package.RequestSHA256 != "" {
			packageKeys = append(packageKeys, "actor_id", "request_sha256")
		}
		if !hardeningObjectJSONShape(value, packageKeys) {
			return out, bad
		}
		canonical["signed_security"] = out.Package
	}
	if _, ok := fields["verify_waf_only"]; ok {
		if !out.VerifyWAFOnly || out.Package == nil || !sharedWAFUpdate(target, action, out.Version) {
			return out, bad
		}
		canonical["verify_waf_only"] = true
	}
	_, hasAttempt := fields["native_attempt"]
	_, hasRetry := fields["native_retry"]
	if hasAttempt || hasRetry {
		attempt, err := readNativeInstallAttempt(raw)
		if err != nil || !hasAttempt || !hasRetry || !ValidID(attempt.ID) || !sharedWAFUpdate(target, action, out.Version) || string(fields["native_retry"]) != "true" && string(fields["native_retry"]) != "false" {
			return out, bad
		}
		canonical["native_attempt"], canonical["native_retry"] = attempt.ID, attempt.Retry
	}
	if _, ok := fields["intrusion_dispatch"]; ok {
		if !intrusionJournalJob(target, "software_"+action) || out.IntrusionDispatch != "prepared" && out.IntrusionDispatch != "sent" {
			return out, bad
		}
		canonical["intrusion_dispatch"] = out.IntrusionDispatch
	}
	encoded, err := json.Marshal(canonical)
	// Earlier journal transitions used the closed typed envelope's field order.
	typed, typedErr := json.Marshal(out)
	if err != nil || !bytes.Equal(encoded, []byte(raw)) && (typedErr != nil || !bytes.Equal(typed, []byte(raw))) {
		return out, bad
	}
	return out, nil
}
