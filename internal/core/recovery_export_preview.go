package core

// Authentication is separate from applying an authenticated collection to a
// destination. Neither this report nor the route grants restoration authority.
type RecoveryExportPreviewRequest struct {
	Export     RecoveryExport `json:"export"`
	Passphrase string         `json:"passphrase"`
}

type RecoveryExportPreview struct {
	ExportID             string   `json:"export_id"`
	CollectionID         string   `json:"collection_id"`
	Format               string   `json:"format"`
	Scope                string   `json:"scope"`
	Schema               int      `json:"schema"`
	Architecture         string   `json:"architecture"`
	ArchitectureMatches  bool     `json:"architecture_matches"`
	SnapshotSHA256       string   `json:"snapshot_sha256"`
	Members              int      `json:"members"`
	NativeWAFComponents  int      `json:"native_waf_components"`
	PlainBytes           int64    `json:"plain_bytes"`
	CipherBytes          int64    `json:"cipher_bytes"`
	CipherSHA256         string   `json:"cipher_sha256"`
	Authenticated        bool     `json:"authenticated"`
	DestinationWritten   bool     `json:"destination_written"`
	WholeMachineRestored bool     `json:"whole_machine_restored"`
	Limitations          []string `json:"limitations"`
}

func ValidRecoveryExportPreview(v RecoveryExport, p RecoveryExportPreview) bool {
	return v.State == "succeeded" && ValidID(p.CollectionID) && p.ExportID == v.ID &&
		p.Format == v.Format && p.Scope == "managed-public-websites-and-registered-SQL-with-control-metadata" &&
		p.Schema == v.Backup.Schema && p.Architecture == v.Backup.Arch && p.SnapshotSHA256 == v.Backup.SHA256 &&
		p.Members == v.Members && p.NativeWAFComponents == v.Components && p.PlainBytes > 0 &&
		p.CipherBytes == v.Bytes && p.CipherSHA256 == v.SHA256 && p.Authenticated &&
		!p.DestinationWritten && !p.WholeMachineRestored && len(p.Limitations) > 0
}
