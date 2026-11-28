//go:build linux

package executor

import (
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"testing"
)

func TestRuntimeInstallRecordIdentityAndStateValidation(t *testing.T) {
	const id = "35635635635635635635635635635635"
	base := InstallStatus{JobID: id, ReleaseID: runtimecatalog.PHP[0].ID, State: "running", Steps: []core.Step{{Message: "original"}}}
	for _, state := range []string{"queued", "running", "failed", "succeeded"} {
		record := base
		record.State = state
		if err := validateRuntimeInstallStatus(record, id); err != nil {
			t.Fatal("legacy record rejected", state, err)
		}
	}
	for _, mutation := range []func(*InstallStatus){
		func(s *InstallStatus) { s.JobID = core.ID() },
		func(s *InstallStatus) { s.AttemptID = "unknown" },
		func(s *InstallStatus) { s.ReleaseID = "php-unknown" },
		func(s *InstallStatus) { s.State = "unknown" },
		func(s *InstallStatus) { s.Error = "contradictory running error" },
		func(s *InstallStatus) { s.ExtensionID = "unknown" },
		func(s *InstallStatus) { s.Steps = make([]core.Step, 129) },
	} {
		record := base
		mutation(&record)
		if err := validateRuntimeInstallStatus(record, id); err == nil {
			t.Fatal("unverifiable native record accepted", record)
		}
	}
}
