package core

import "time"

type RecoveryImportCheck struct {
	Code   string `json:"code"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type RecoveryImportPrecheck struct {
	ID                 string                `json:"id"`
	State              string                `json:"state"`
	UpdatedAt          string                `json:"updated_at"`
	Error              string                `json:"error,omitempty"`
	CollectionID       string                `json:"collection_id,omitempty"`
	SnapshotSHA256     string                `json:"snapshot_sha256,omitempty"`
	SourceSchema       int                   `json:"source_schema"`
	SourceArchitecture string                `json:"source_architecture,omitempty"`
	TargetArchitecture string                `json:"target_architecture,omitempty"`
	TargetOS           string                `json:"target_os,omitempty"`
	Checks             []RecoveryImportCheck `json:"checks,omitempty"`
	Components         []RecoveryComponent   `json:"components,omitempty"`
	Runtimes           []RecoveryRuntime     `json:"runtimes,omitempty"`
	Phases             []string              `json:"phases,omitempty"`
	Limitations        []string              `json:"limitations,omitempty"`
	TargetCheckedAt    string                `json:"target_checked_at,omitempty"`
	ReadyToApply       bool                  `json:"ready_to_apply"`
	DestinationApplied bool                  `json:"destination_applied"`
}

func ValidRecoveryImportPrecheck(v RecoveryImportPrecheck) bool {
	if !ValidID(v.ID) || v.DestinationApplied || len(v.Error) > 300 || v.ReadyToApply && !RecoveryImportChecksPassed(v) {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.UpdatedAt); err != nil {
		return false
	}
	if v.State == "running" || v.State == "interrupted" || v.State == "failed" {
		return len(v.Checks) == 0 && len(v.Components) == 0 && len(v.Runtimes) == 0 && len(v.Phases) == 0 && len(v.Limitations) == 0 && v.CollectionID == "" && v.SnapshotSHA256 == "" && v.TargetCheckedAt == "" && v.SourceSchema == 0 && v.SourceArchitecture == "" && v.TargetArchitecture == "" && v.TargetOS == ""
	}
	if v.State != "complete" || !ValidID(v.CollectionID) || !validLowerSHA256(v.SnapshotSHA256) || v.SourceSchema < 38 || v.SourceSchema > 1000 || (v.SourceArchitecture != "amd64" && v.SourceArchitecture != "arm64") || (v.TargetArchitecture != "amd64" && v.TargetArchitecture != "arm64") || len(v.TargetOS) == 0 || len(v.TargetOS) > 180 || v.Error != "" || len(v.Checks) < 1 || len(v.Checks) > 40 || len(v.Components) > 1000 || len(v.Runtimes) > 200 || len(v.Phases) < 1 || len(v.Phases) > 20 || len(v.Limitations) > 20 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.TargetCheckedAt); err != nil {
		return false
	}
	seen := map[string]bool{}
	for _, c := range v.Checks {
		if c.Code == "" || len(c.Code) > 80 || seen[c.Code] || (c.Status != "pass" && c.Status != "blocked" && c.Status != "warning") || len(c.Detail) == 0 || len(c.Detail) > 400 {
			return false
		}
		seen[c.Code] = true
	}
	for _, c := range v.Components {
		if (c.Kind != "site" && c.Kind != "database" && c.Kind != "mariadb" && c.Kind != "system") || !ValidID(c.TargetID) || c.Status != "verified" || c.Bytes < 1 || !validLowerSHA256(c.SHA256) || len(c.Name) > 180 || len(c.Detail) > 400 {
			return false
		}
	}
	for _, r := range v.Runtimes {
		if len(r.ID) == 0 || len(r.ID) > 120 || len(r.Family) > 40 || len(r.Version) > 40 || len(r.Architecture) > 20 {
			return false
		}
	}
	for _, line := range append(append([]string{}, v.Phases...), v.Limitations...) {
		if len(line) == 0 || len(line) > 500 {
			return false
		}
	}
	return true
}

// Readiness requires the full known plan. An empty or truncated list of green
// checks is never authorization to replace the target's control database.
func RecoveryImportChecksPassed(v RecoveryImportPrecheck) bool {
	if v.State != "complete" || v.SourceSchema < 53 || v.SourceArchitecture != v.TargetArchitecture {
		return false
	}
	required := map[string]bool{}
	for _, name := range []string{"architecture", "collection_scope", "schema", "mysql_plan", "mariadb_plan", "website_plan", "target_os", "target_database", "target_schema", "target_empty", "target_jobs", "runtime_versions", "restore_coordinator"} {
		required[name] = true
	}
	seen := map[string]bool{}
	for _, check := range v.Checks {
		if check.Status != "pass" || seen[check.Code] {
			return false
		}
		seen[check.Code] = true
		delete(required, check.Code)
	}
	return len(required) == 0
}
