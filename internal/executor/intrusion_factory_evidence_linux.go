//go:build linux

package executor

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Bounded metadata already read by the fixed file transaction. It explains a
// refusal without performing another read, modifying a record or authorizing
// a retry. In particular, ctime regression is not evidence of a foreign inode.
type intrusionFactoryEvidenceError struct {
	Message    string
	Step       string
	Reason     string
	Expected   *intrusionRejoinPin
	Actual     *intrusionRejoinPin
	PreviousAt string
	ActualAt   string
	Cause      error
}

func (e *intrusionFactoryEvidenceError) Error() string {
	metadata, _ := json.Marshal(struct {
		Step       string              `json:"step"`
		Reason     string              `json:"reason"`
		Expected   *intrusionRejoinPin `json:"expected,omitempty"`
		Actual     *intrusionRejoinPin `json:"actual,omitempty"`
		PreviousAt string              `json:"previous_at,omitempty"`
		ActualAt   string              `json:"actual_at,omitempty"`
	}{e.Step, e.Reason, e.Expected, e.Actual, e.PreviousAt, e.ActualAt})
	return fmt.Sprintf("%s；原读取证据=%s", e.Message, metadata)
}

func (e *intrusionFactoryEvidenceError) Unwrap() error { return e.Cause }

func intrusionFactoryPinRefusal(step, message string, expected, actual intrusionRejoinPin, cause error) error {
	differences := []string{}
	if cause != nil {
		differences = append(differences, "read-failed")
	} else {
		for _, field := range []struct {
			name string
			same bool
		}{{"exists", expected.Exists && actual.Exists}, {"device", expected.Device == actual.Device}, {"inode", expected.Inode == actual.Inode},
			{"mode", expected.Mode == actual.Mode}, {"uid", expected.UID == actual.UID}, {"gid", expected.GID == actual.GID},
			{"size", expected.Size == actual.Size}, {"sha256", expected.SHA256 == actual.SHA256}, {"mtime", expected.Modified == actual.Modified},
			{"ctime-regression", actual.Changed >= expected.Changed}} {
			if !field.same {
				differences = append(differences, field.name)
			}
		}
	}
	return &intrusionFactoryEvidenceError{Message: message, Step: step, Reason: strings.Join(differences, ","), Expected: &expected, Actual: &actual, Cause: cause}
}

func intrusionFactoryTimeRefusal(step, message, previous, actual string) error {
	return &intrusionFactoryEvidenceError{Message: message, Step: step, Reason: "record-time-regression", PreviousAt: previous, ActualAt: actual}
}

func intrusionFactoryWriteTimeAdmission(step, previous, actual string) error {
	if !hardeningCanonicalTime(previous) || !hardeningCanonicalTime(actual) {
		return &intrusionFactoryEvidenceError{Message: "目标配置写入缺规范原时间", Step: step, Reason: "noncanonical-time", PreviousAt: previous, ActualAt: actual}
	}
	if actual < previous {
		return intrusionFactoryTimeRefusal(step, "目标配置写入前发现墙钟倒退，未写入新记录", previous, actual)
	}
	return nil
}
