package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestIntrusionRecoveryQueuesOneOriginalAndBindsWorkerPayload(t *testing.T) {
	s := testStore(t)
	original := ID()
	digest := Hash("immutable original plan")
	settings := map[string]any{"transaction_id": original, "plan_sha256": digest, "confirm": original}
	job, err := s.QueueSoftwareAction("intrusion-prevention", "recover", settings, "intrusion-original-recovery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.QueueSoftwareAction("intrusion-prevention", "recover", settings, "intrusion-original-recovery", "admin")
	if err != nil || again != job || job == original {
		t.Fatal("recovery forked or reused producer identity", again, err)
	}
	var kind, payload string
	if err = s.DB.QueryRow("SELECT kind,payload FROM runtime_jobs WHERE id=?", job).Scan(&kind, &payload); err != nil || kind != "software_recover" {
		t.Fatal(kind, err)
	}
	var stored struct {
		Settings map[string]any `json:"settings"`
		Version  string         `json:"version"`
	}
	if err = json.Unmarshal([]byte(payload), &stored); err != nil || len(stored.Settings) != 2 || stored.Settings["transaction_id"] != original || stored.Settings["plan_sha256"] != digest || stored.Version != "" {
		t.Fatal(payload, err)
	}
	request, err := softwareExecutorPayload("intrusion-prevention", job, stored.Settings, stored.Version)
	if err != nil || len(request) != 3 || request["job_id"] != job {
		t.Fatal(request, err)
	}
	for _, bad := range []string{"", "foreign", original + "x"} {
		if _, err = softwareExecutorPayload("intrusion-prevention", bad, stored.Settings, ""); err == nil {
			t.Fatal("worker accepted missing original queue id")
		}
	}
	var audits int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE action='software.recover' AND target='intrusion-prevention'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal(audits, err)
	}
	changed := map[string]any{"transaction_id": original, "plan_sha256": Hash("other"), "confirm": original}
	if _, err = s.QueueSoftwareAction("intrusion-prevention", "recover", changed, "intrusion-original-recovery", "admin"); err == nil {
		t.Fatal("idempotency accepted a different original plan")
	}
}

func TestIntrusionRecoveryRejectsUnknownOrUnconfirmedAuthorityBeforeSQL(t *testing.T) {
	id := ID()
	digest := Hash("original")
	valid := fmt.Sprintf(`{"settings":{"transaction_id":%q,"plan_sha256":%q,"confirm":%q}}`, id, digest, id)
	if _, err := decodeIntrusionRecoveryBody([]byte(valid)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"duplicate-outer":   strings.Replace(valid, `{"settings":`, `{"settings":{},"settings":`, 1),
		"duplicate-source":  strings.Replace(valid, `"plan_sha256":`, `"plan_sha256":"other","plan_sha256":`, 1),
		"escaped-duplicate": strings.Replace(valid, `"confirm":`, `"\u0063onfirm":"other","confirm":`, 1),
		"case-fold":         strings.Replace(valid, `"settings"`, `"Settings"`, 1),
		"wrong-confirm":     strings.Replace(valid, `"confirm":"`+id, `"confirm":"`+ID(), 1),
		"uppercase":         strings.Replace(valid, digest, strings.ToUpper(digest), 1),
		"extra":             strings.Replace(valid, `"confirm":`, `"script":"foreign","confirm":`, 1),
		"trailing":          valid + `{}`, "null": `{"settings":null}`, "oversize": valid + strings.Repeat(" ", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeIntrusionRecoveryBody([]byte(raw)); err == nil {
				t.Fatal("ambiguous authority accepted")
			}
		})
	}
	s := testStore(t)
	for _, settings := range []map[string]any{{"transaction_id": id, "plan_sha256": digest}, {"transaction_id": id, "plan_sha256": digest, "confirm": ID()}, {"transaction_id": id, "sha256": digest, "confirm": id}} {
		if _, err := s.QueueSoftwareAction("intrusion-prevention", "recover", settings, "invalid-recover", "admin"); err == nil {
			t.Fatal("invalid recovery queued")
		}
	}
	var count int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&count); err != nil || count != 0 {
		t.Fatal("rejected intent changed queue", count, err)
	}
}

func TestIntrusionFixedVersionCannotBeInventedBySignedCatalog(t *testing.T) {
	if SoftwareImplementationVersion("intrusion-prevention") != IntrusionAppVersion || ValidateSoftwareUpdate("intrusion-prevention", IntrusionAppVersion) != nil {
		t.Fatal("implementation version missing")
	}
	for _, version := range []string{"1.1", "1.0", "1.1.0-alias", "1.1.1", "2.0.0"} {
		if ValidateSoftwareUpdate("intrusion-prevention", version) == nil {
			t.Fatal("nonexact version admitted", version)
		}
	}
}
