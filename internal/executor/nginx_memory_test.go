package executor

import (
	"fmt"
	"strings"
	"testing"
)

func TestNginxValidationRejectsDepletedAndUnknownMemoryBeforeNativeWork(t *testing.T) {
	for _, info := range []string{
		"MemTotal: 2021684 kB\nMemAvailable: 48516 kB\nSwapTotal: 0 kB\n", // M374 actual incident.
		"MemTotal: 2021684 kB\nMemFree: 2000000 kB\n",
		"MemAvailable: -1 kB\n", "MemAvailable: 999999999999999999999 kB\n", "MemAvailable: 2000000 MB\n",
	} {
		if err := checkNginxValidationMemory([]byte(info), 8); err == nil || !strings.Contains(err.Error(), "未启动") {
			t.Fatal("unverified/depleted host admitted another native parser", info, err)
		}
	}
}

func TestNginxMemoryAdmissionUsesCandidateScopesAndKeepsSystemReserve(t *testing.T) {
	info := []byte("MemAvailable: 524288 kB\n")
	if err := checkNginxValidationMemory(info, 4); err != nil {
		t.Fatal("a smaller proposed policy was charged for the removed scopes", err)
	}
	if err := checkNginxValidationMemory(info, 8); err == nil {
		t.Fatal("eight native policies bypassed the larger transient reservation")
	}
	need, err := nginxValidationMemoryRequired(8)
	if err != nil || need != 768*nginxMemoryMiB {
		t.Fatal("incorrect current fixed-recipe reservation", need, err)
	}
	for _, available := range []uint64{need, need + nginxMemoryMiB} {
		if err := checkNginxValidationMemory([]byte(fmt.Sprintf("MemAvailable: %d kB\n", available/1024)), 8); err != nil {
			t.Fatal("sufficient verified headroom refused", err)
		}
	}
	if err := checkNginxValidationMemory([]byte(fmt.Sprintf("MemAvailable: %d kB\n", (need-1024)/1024)), 8); err == nil {
		t.Fatal("system reserve was borrowed by native work")
	}
	for _, scopes := range []int{-1, 1025} {
		if _, err := nginxValidationMemoryRequired(scopes); err == nil {
			t.Fatal("invalid/overflowing native policy count admitted", scopes)
		}
	}
}

func TestNginxMemoryAdmissionBindsExactFormatAndSharedHeadroom(t *testing.T) {
	info := []byte("MemAvailable: 524288 kB\n")
	old := nginxValidationPolicy{Scopes: 8, Version: "2.5.2"}
	shared := nginxValidationPolicy{Scopes: 8, Version: "2.6.0"}
	if checkNginxPolicyMemory(info, old) == nil || checkNginxPolicyMemory(info, shared) != nil {
		t.Fatal("historical and shared parsers received the same reservation")
	}
	need, err := nginxValidationMemoryForPolicy(shared)
	if err != nil || need != 352*nginxMemoryMiB {
		t.Fatal("shared profile lost its host reserve", need, err)
	}
	for _, available := range []uint64{need - 1024, 48516 * 1024, 0} {
		if checkNginxPolicyMemory([]byte(fmt.Sprintf("MemAvailable: %d kB\n", available/1024)), shared) == nil {
			t.Fatal("shared parser borrowed protected host headroom", available)
		}
	}
	if err := checkNginxPolicyMemory([]byte(fmt.Sprintf("MemAvailable: %d kB\n", need/1024)), shared); err != nil {
		t.Fatal("exact verified shared allowance rejected", err)
	}
	for _, version := range []string{"2.6.1", "2.6.2"} {
		compatible := nginxValidationPolicy{Scopes: shared.Scopes, Version: version}
		if required, err := nginxValidationMemoryForPolicy(compatible); err != nil || required != need {
			t.Fatal("compatibility release changed the verified shared-rules reserve", version, required, err)
		}
	}
	for _, version := range []string{"", "2.0.1", "2.6", "2.6.0-dev", "2.6.3", "3.0.0"} {
		if checkNginxPolicyMemory([]byte("MemAvailable: 16777216 kB\n"), nginxValidationPolicy{Scopes: 8, Version: version}) == nil {
			t.Fatal("unknown or body-incompatible format admitted", version)
		}
	}
}
