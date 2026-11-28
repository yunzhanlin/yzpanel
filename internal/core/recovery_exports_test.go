package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func recoveryExportTestBackup(t *testing.T, s *Store) SystemBackup {
	t.Helper()
	b := SystemBackup{ID: ID(), Format: "panel-backup-v1", Bytes: 1024, SHA256: Hash("control"), Files: 3, Schema: 54, Arch: "amd64", CreatedAt: Now()}
	if err := s.RecordSystemBackup(b, "admin"); err != nil {
		t.Fatal(err)
	}
	return b
}
func TestRecoveryExportReservationBoundIdempotencyNoPassword(t *testing.T) {
	s := testStore(t)
	b := recoveryExportTestBackup(t, s)
	password := "private-export-password"
	v, err := s.ReserveRecoveryExport(b.ID, true, password, "same-operation", "admin")
	if err != nil || v.State != "reserved" || v.Backup != b || !v.NativeWAF {
		t.Fatal(v, err)
	}
	again, err := s.ReserveRecoveryExport(b.ID, true, password, "same-operation", "admin")
	if err != nil || again.ID != v.ID {
		t.Fatal(again, err)
	}
	for _, kind := range []string{"password", "native", "snapshot"} {
		t.Run(kind, func(t *testing.T) {
			id, native, pass := b.ID, true, password
			switch kind {
			case "password":
				pass += "changed"
			case "native":
				native = false
			case "snapshot":
				id = recoveryExportTestBackup(t, s).ID
			}
			if _, err := s.ReserveRecoveryExport(id, native, pass, "same-operation", "admin"); err == nil {
				t.Fatal("same key drift accepted")
			}
		})
	}
	if _, err := s.ReserveRecoveryExport(b.ID, true, password, "another-operation", "admin"); err == nil {
		t.Fatal("concurrent export accepted")
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), password) || strings.Contains(string(raw), "request_hmac") {
		t.Fatal("private request returned")
	}
	var payload, mac string
	if err = s.DB.QueryRow(`SELECT snapshot_json,request_hmac FROM recovery_exports WHERE id=?`, v.ID).Scan(&payload, &mac); err != nil || strings.Contains(payload, password) || len(mac) != 64 {
		t.Fatal(payload, mac, err)
	}
	var audit string
	s.DB.QueryRow(`SELECT group_concat(target||result) FROM audit_logs WHERE action='recovery.export.reserve'`).Scan(&audit)
	if strings.Contains(audit, password) {
		t.Fatal("password audited")
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	got, err := s.RecoveryExport(v.ID)
	if err != nil || got != v {
		t.Fatal("restart reservation changed", got, err)
	}
}
func TestRecoveryExportImmutableCompletedScopeAndRetryState(t *testing.T) {
	s := testStore(t)
	b := recoveryExportTestBackup(t, s)
	v, err := s.ReserveRecoveryExport(b.ID, true, "private-export-password", "operation", "admin")
	if err != nil {
		t.Fatal(err)
	}
	v.State, v.Phase = "running", "native_logs"
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	v.State, v.Phase = "interrupted", "password_required"
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	// Only the same reservation can be resumed, with the same original inputs.
	again, err := s.ReserveRecoveryExport(b.ID, true, "private-export-password", "operation", "admin")
	if err != nil || again.ID != v.ID {
		t.Fatal(again, err)
	}
	v.State, v.Phase, v.Bytes, v.SHA256, v.Format, v.Members, v.Components = "succeeded", "complete", 1024, Hash("set"), "panel-recovery-set-v2", 1, 2
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	before, err := s.RecoveryExport(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal("identical completion replay", err)
	}
	for _, kind := range []string{"digest", "source", "native", "state", "components"} {
		t.Run(kind, func(t *testing.T) {
			bad := v
			switch kind {
			case "digest":
				bad.SHA256 = Hash("other")
			case "source":
				bad.Backup.SHA256 = Hash("other")
			case "native":
				bad.NativeWAF = false
			case "state":
				bad.State = "running"
				bad.Bytes = 0
				bad.SHA256 = ""
				bad.Format = ""
				bad.Members = 0
				bad.Components = 0
			case "components":
				bad.Components = 1
			}
			if err := s.RecordRecoveryExportStatus(bad); err == nil {
				t.Fatal("completed identity changed")
			}
		})
	}
	after, err := s.RecoveryExport(v.ID)
	if err != nil || after != before {
		t.Fatal("original completed record changed", after, err)
	}
	if _, err = s.ReserveRecoveryExport(b.ID, false, "different-password", "new-operation", "admin"); err != nil {
		t.Fatal("completed export blocks new operation", err)
	}
}

func TestRecoveryExportPinsOriginalArtifactsUntilVerifiedOrFailed(t *testing.T) {
	s := testStore(t)
	b := recoveryExportTestBackup(t, s)
	v, err := s.ReserveRecoveryExport(b.ID, false, "private-export-password", "pin-operation", "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"reserved", "running", "interrupted"} {
		v.State = state
		v.UpdatedAt = Now()
		if state != "reserved" {
			if err = s.RecordRecoveryExportStatus(v); err != nil {
				t.Fatal(err)
			}
		}
		for _, kind := range []string{"site", "database", "mariadb", "system"} {
			if pinned, err := s.BackupArtifactPinned(kind, ID()); err != nil || !pinned {
				t.Fatal("original can be cleaned while export pending", state, kind, err)
			}
		}
	}
	v.State = "failed"
	v.Error = "retained failed fixture"
	if err = s.RecordRecoveryExportStatus(v); err != nil {
		t.Fatal(err)
	}
	if pinned, err := s.BackupArtifactPinned("site", ID()); err != nil || pinned {
		t.Fatal("terminal export retains unrelated archive references", pinned, err)
	}
}
