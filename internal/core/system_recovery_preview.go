package core

import "net/http"

type SystemRecoveryPreviewRequest struct {
	Backup     SystemBackup `json:"backup"`
	Passphrase string       `json:"passphrase"`
}

type RecoveryComponent struct {
	Kind            string `json:"kind"`
	TargetID        string `json:"target_id"`
	ParentID        string `json:"parent_id,omitempty"`
	ParentName      string `json:"parent_name,omitempty"`
	Name            string `json:"name"`
	ReleaseID       string `json:"release_id,omitempty"`
	RequiredVersion string `json:"required_version,omitempty"`
	BackupID        string `json:"backup_id,omitempty"`
	BackupVersion   string `json:"backup_version,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
	Bytes           int64  `json:"bytes"`
	SHA256          string `json:"sha256,omitempty"`
	Status          string `json:"status"`
	Detail          string `json:"detail"`
}

type RecoveryRuntime struct {
	ID           string `json:"id"`
	Family       string `json:"family"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

// Readiness for a new machine is deliberately separate from local archive
// integrity. This preview neither writes restored data nor installs services.
type SystemRecoveryPreview struct {
	SnapshotID                  string              `json:"snapshot_id"`
	SnapshotSHA256              string              `json:"snapshot_sha256"`
	SnapshotCreatedAt           string              `json:"snapshot_created_at"`
	Schema                      int                 `json:"schema"`
	Architecture                string              `json:"architecture"`
	ArchitectureMatches         bool                `json:"architecture_matches"`
	ArchivedSitesExcluded       int                 `json:"archived_sites_excluded"`
	Components                  []RecoveryComponent `json:"components"`
	Runtimes                    []RecoveryRuntime   `json:"runtimes"`
	Verified                    int                 `json:"verified"`
	Blocked                     int                 `json:"blocked"`
	AllComponentsVerified       bool                `json:"all_components_verified"`
	ReadyForWholeMachineRestore bool                `json:"ready_for_whole_machine_restore"`
	DestinationWritten          bool                `json:"destination_written"`
	Limitations                 []string            `json:"limitations"`
}

func (a *Server) systemRecoveryPreviewRoute(m *http.ServeMux) {
	m.HandleFunc("POST /api/backups/system/{id}/recovery-preview", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		backup, err := a.Store.SystemBackup(r.PathValue("id"))
		if err != nil {
			fail(w, 404, "控制面快照不存在")
			return
		}
		var in struct {
			Passphrase string `json:"passphrase"`
		}
		if !decode(w, r, &in) {
			return
		}
		if len(in.Passphrase) < 12 || len(in.Passphrase) > 256 {
			fail(w, 409, "恢复密码应为 12–256 个字符")
			return
		}
		var report SystemRecoveryPreview
		err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/system-backups/recovery-preview", SystemRecoveryPreviewRequest{Backup: backup, Passphrase: in.Passphrase}, &report)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		_ = a.Store.Audit(u.Username, "system.backup.recovery-preview", backup.ID, "success")
		send(w, 200, report)
	}))
}
