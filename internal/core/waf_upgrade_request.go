package core

// The target is a compiled exact app version. Sites is the complete Core list,
// not a paginated browser view; attempt identity is persisted with the job.
type WAFUpgradeRequest struct {
	JobID      string `json:"job_id"`
	AttemptID  string `json:"attempt_id"`
	Version    string `json:"version"`
	Retry      bool   `json:"retry"`
	VerifyOnly bool   `json:"verify_only,omitempty"`
	Sites      []Site `json:"sites"`
}
