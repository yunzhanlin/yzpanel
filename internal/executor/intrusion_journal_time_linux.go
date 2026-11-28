//go:build linux

package executor

import _ "embed"

// Fixed startup component. The lifecycle/installer must publish and attest it
// under their original transaction before selecting this launcher. Merely
// embedding it does not qualify a signed module or replace a running daemon.
//
//go:embed intrusion_journal_time_guard.py
var intrusionJournalTimeGuardScript string
