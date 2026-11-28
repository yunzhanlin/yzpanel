package core

import (
	"encoding/hex"
	"strings"
	"time"
)

const RecoveryImportMax int64 = 164 * 1024 * 1024 * 1024
const RecoveryImportChunkMax int64 = 32 * 1024 * 1024

type RecoveryImport struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	Received  int64  `json:"received"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func ValidRecoveryImportStage(v RecoveryImportStage) bool {
	if !ValidID(v.ID) || v.DestinationApplied || len(v.Error) > 300 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.UpdatedAt); err != nil {
		return false
	}
	if v.State == "verified" {
		d, err := hex.DecodeString(v.SnapshotSHA256)
		return err == nil && len(d) == 32 && ValidID(v.CollectionID) && v.Phase == "complete" && v.Error == "" && v.Schema >= 38 && v.Members >= 0 && v.Members <= 1000 && (v.NativeWAFComponents == 0 || v.NativeWAFComponents == 2) && v.StagedFiles == v.Members+v.NativeWAFComponents+2 && (v.Architecture == "amd64" || v.Architecture == "arm64")
	}
	return (v.State == "running" || v.State == "interrupted" || v.State == "failed") && (v.Phase == "authenticate" || v.Phase == "staging")
}

type RecoveryImportStage struct {
	ID                  string `json:"id"`
	State               string `json:"state"`
	Phase               string `json:"phase"`
	Error               string `json:"error,omitempty"`
	CollectionID        string `json:"collection_id,omitempty"`
	SnapshotSHA256      string `json:"snapshot_sha256,omitempty"`
	Schema              int    `json:"schema"`
	Architecture        string `json:"architecture,omitempty"`
	Members             int    `json:"members"`
	NativeWAFComponents int    `json:"native_waf_components"`
	StagedFiles         int    `json:"staged_files"`
	UpdatedAt           string `json:"updated_at"`
	DestinationApplied  bool   `json:"destination_applied"`
}

func ValidRecoveryImport(v RecoveryImport) bool {
	d, err := hex.DecodeString(v.SHA256)
	if !ValidID(v.ID) || v.Name == "" || len(v.Name) > 180 || strings.ContainsAny(v.Name, "/\\\x00\r\n") || !strings.HasSuffix(v.Name, ".prset.age") || v.Bytes < 1 || v.Bytes > RecoveryImportMax || err != nil || len(d) != 32 || strings.ToLower(v.SHA256) != v.SHA256 || v.Received < 0 || v.Received > v.Bytes {
		return false
	}
	return (v.State == "receiving" && v.Received <= v.Bytes) || ((v.State == "verifying" || v.State == "verify_interrupted" || v.State == "verify_failed" || v.State == "uploaded") && v.Received == v.Bytes)
}
