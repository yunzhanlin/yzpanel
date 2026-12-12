// Package nginxcontrol holds the fixed native Nginx control envelope shared by
// Core, Root and their independently rendered recovery units.
package nginxcontrol

import "time"

const (
	Validation       = 45 * time.Second
	Inspection       = 60 * time.Second
	ServicePreflight = Validation + 15*time.Second
	ServiceResponse  = ServicePreflight + Restart + 10*time.Second
	Restart          = 100 * time.Second // Covers the managed 90s start and 5s stop.
	Operation        = 5 * time.Minute
	Recovery         = 4 * time.Minute
	RollbackLockWait = 45 * time.Second
	RollbackAttempt  = RollbackLockWait + Recovery + 5*time.Second
	RollbackUnit     = 5 * time.Minute
	BootRecovery     = 3 * time.Minute
	BootRecoveryUnit = 200 * time.Second
	Response         = Operation + Recovery + 10*time.Second
	Call             = Response + 10*time.Second
)
