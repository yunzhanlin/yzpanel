//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"time"
)

// Published only after the original full image/authorization and quiescence
// checks, before leaving a phase that cannot have started replacement SQL.
// Bind the entire original journal, including an existing safety backup; an
// absent backup by itself is never evidence that replacement did not start.
type mysqlWholeRestorePreservation struct {
	Format            int    `json:"format"`
	FromPhase         string `json:"from_phase"`
	OriginalUpdatedAt string `json:"original_updated_at"`
	JournalSHA256     string `json:"journal_SHA256"`
	CreatedAt         string `json:"created_at"`
	Binding           string `json:"binding"`
}

func mysqlWholePreservationPhase(phase string) bool {
	return phase == "prepared" || phase == "secured" || phase == "backup_ready" || phase == "aborting"
}

func mysqlWholePreservationBinding(p mysqlWholeRestorePreservation) string {
	p.Binding = ""
	raw, _ := json.Marshal(p)
	return core.Hash(string(raw))
}

func mysqlWholePreservationJournalSHA(j mysqlOverwriteJournal, p mysqlWholeRestorePreservation) string {
	cutover, data := *j.Restore, *j.Restore.Data
	data.Preservation = nil
	cutover.Data = &data
	j.Restore = &cutover
	j.Phase, j.UpdatedAt = p.FromPhase, p.OriginalUpdatedAt
	raw, _ := json.Marshal(j)
	return core.Hash(string(raw))
}

func validMySQLWholeRestorePreservation(j mysqlOverwriteJournal) bool {
	if j.Restore == nil || j.Restore.Data == nil || j.Restore.Data.Preservation == nil {
		return false
	}
	p := *j.Restore.Data.Preservation
	if !core.WholeInstanceDatabaseRestore(j.Operation.Restore) || p.Format != 1 || !mysqlWholePreservationPhase(p.FromPhase) || p.Binding != mysqlWholePreservationBinding(p) || !validMySQLPrivilegeSHA(p.JournalSHA256) || j.Imported != (mysqlFingerprint{}) || j.Restore.Data.Forward != nil || j.Restore.Data.Rollback != nil || p.FromPhase == "backup_ready" && j.Backup.ID == "" {
		return false
	}
	if j.Backup.ID == "" && !core.SameDatabaseBackup(j.Backup, core.DatabaseBackup{}) {
		return false
	}
	if j.Phase != p.FromPhase && j.Phase != "aborting" && j.Phase != "restored" && j.Phase != "rolled_back" {
		return false
	}
	if _, e := time.Parse(time.RFC3339, p.OriginalUpdatedAt); e != nil {
		return false
	}
	if _, e := time.Parse(time.RFC3339, p.CreatedAt); e != nil {
		return false
	}
	return p.JournalSHA256 == mysqlWholePreservationJournalSHA(j, p)
}

// Caller has just verified the original image, complete authorization graph
// and owned quiescent guard while holding the instance/runtime/archive locks.
// A visible intent is immutable and also fences the forward import path.
func preserveMySQLWholeBeforeReplaceAt(base string, j *mysqlOverwriteJournal) error {
	if !validOverwriteJournal(*j) || !validMySQLWholeRestoreData(*j) {
		return errors.New("原完整数据守卫无效，未发布数据保留凭据")
	}
	if j.Restore.Data.Preservation != nil {
		if !validMySQLWholeRestorePreservation(*j) {
			return errors.New("原数据保留凭据变化，未重建")
		}
		return nil
	}
	if !mysqlWholePreservationPhase(j.Phase) || j.Imported != (mysqlFingerprint{}) || j.Restore.Data.Forward != nil || j.Restore.Data.Rollback != nil {
		return errors.New("原数据替换可能已经开始，不能补造未替换凭据")
	}
	p := mysqlWholeRestorePreservation{Format: 1, FromPhase: j.Phase, OriginalUpdatedAt: j.UpdatedAt, CreatedAt: core.Now()}
	p.JournalSHA256 = mysqlWholePreservationJournalSHA(*j, p)
	p.Binding = mysqlWholePreservationBinding(p)
	next, cutover, data := *j, *j.Restore, *j.Restore.Data
	data.Preservation = &p
	cutover.Data = &data
	next.Restore, next.UpdatedAt = &cutover, core.Now()
	if e := saveOverwriteJournal(base, next); e != nil {
		return e // Rename may be visible: never infer that no intent exists.
	}
	*j = next
	return nil
}

func mysqlWholeRestoreDataPreserved(j mysqlOverwriteJournal) bool {
	return j.Phase == "rolled_back" && validMySQLWholeRestorePreservation(j)
}
