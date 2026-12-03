package core

import (
	"encoding/json"
	"fmt"
	"local/panel/internal/appcatalog"
	"strings"
	"testing"
)

func TestIntrusionRecoveryBodyIsClosedAndNeverUsesHardeningSchema(t *testing.T) {
	id, digest := ID(), Hash("intrusion original immutable source")
	valid := fmt.Sprintf(`{"settings":{"transaction_id":%q,"plan_sha256":%q,"confirm":%q}}`, id, digest, id)
	got, err := decodeIntrusionRecoveryBody([]byte(valid))
	if err != nil || len(got) != 3 || got["transaction_id"] != id || got["plan_sha256"] != digest {
		t.Fatal(got, err)
	}
	for name, raw := range map[string]string{
		"duplicate-envelope": strings.Replace(valid, `{"settings":`, `{"settings":{},"settings":`, 1),
		"duplicate-digest":   strings.Replace(valid, `"plan_sha256":`, `"plan_sha256":"other","plan_sha256":`, 1),
		"escaped-duplicate":  strings.Replace(valid, `"plan_sha256":`, `"plan_\u0073ha256":"other","plan_sha256":`, 1),
		"uppercase-key":      strings.Replace(valid, `"settings"`, `"Settings"`, 1),
		"uppercase-digest":   strings.Replace(valid, digest, strings.ToUpper(digest), 1),
		"short-digest":       strings.Replace(valid, digest, digest[:16], 1),
		"foreign-id":         strings.Replace(valid, id, "../foreign", 1),
		"hardening-digest":   strings.Replace(valid, "plan_sha256", "sha256", 1),
		"missing-confirm":    strings.Replace(valid, fmt.Sprintf(`,"confirm":%q`, id), "", 1),
		"confirm":            strings.Replace(valid, `"transaction_id":`, `"confirm":"yes","transaction_id":`, 1),
		"script":             strings.Replace(valid, `"transaction_id":`, `"script":"nft flush ruleset","transaction_id":`, 1),
		"null":               `{"settings":null}`,
		"wrong-type":         strings.Replace(valid, fmt.Sprintf("%q", id), "42", 1),
		"trailing":           valid + `{}`,
		"oversized":          valid + strings.Repeat(" ", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeIntrusionRecoveryBody([]byte(raw)); err == nil {
				t.Fatal("ambiguous recovery authority accepted")
			}
		})
	}
}

func TestIntrusionRecoveryQueueBindsFullOriginalOnceAndAuditsOnce(t *testing.T) {
	s := testStore(t)
	original := ID()
	settings := map[string]any{"transaction_id": original, "plan_sha256": Hash("actual private original"), "confirm": original}
	job, err := s.QueueSoftwareAction("intrusion-prevention", "recover", settings, "intrusion-original-recovery", "admin")
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.QueueSoftwareAction("intrusion-prevention", "recover", settings, "intrusion-original-recovery", "admin")
	if err != nil || job != again {
		t.Fatal("recovery forked", again, err)
	}
	var kind, raw string
	if err = s.DB.QueryRow("SELECT kind,payload FROM runtime_jobs WHERE id=?", job).Scan(&kind, &raw); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Settings map[string]any `json:"settings"`
		Version  string         `json:"version"`
	}
	if kind != "software_recover" || json.Unmarshal([]byte(raw), &payload) != nil || len(payload.Settings) != 2 || payload.Settings["transaction_id"] != settings["transaction_id"] || payload.Settings["plan_sha256"] != settings["plan_sha256"] || payload.Version != "" {
		t.Fatal("original source changed", kind, payload)
	}
	var audits int
	if err = s.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE action='software.recover' AND target='intrusion-prevention'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal("duplicate or missing original audit", audits, err)
	}
	changed := map[string]any{"transaction_id": settings["transaction_id"], "plan_sha256": Hash("different")}
	if _, err = s.QueueSoftwareAction("intrusion-prevention", "recover", changed, "intrusion-original-recovery", "admin"); err == nil {
		t.Fatal("different original reused key")
	}
	for _, target := range []string{"system-hardening", "nginx-waf", "files-sync"} {
		if _, err = s.QueueSoftwareAction(target, "recover", settings, "intrusion-foreign-"+target, "admin"); err == nil {
			t.Fatal("intrusion schema leaked", target)
		}
	}
}

func TestIntrusionVersionRequiresExactSignedInstallAndActualUpdate(t *testing.T) {
	s := testStore(t)
	for _, version := range []string{"", "1.0", "1.0.0", "1.1", "v1.1.0", "1.1.0-alias", "1.1.0", "1.1.1-alias", "1.1.2-alias", "1.1.4", "1.2.0", "01.1.0"} {
		if ValidateSoftwareUpdate("intrusion-prevention", version) == nil {
			t.Fatal("unimplemented or ambiguous update accepted", version)
		}
		if _, err := s.queueSoftwareAction("intrusion-prevention", "install", nil, version, "intrusion-version-"+version, "admin"); err == nil {
			t.Fatal("unsigned/legacy install promoted", version)
		}
	}
	if ValidateSoftwareUpdate("intrusion-prevention", IntrusionAppVersion) != nil {
		t.Fatal("fixed version rejected")
	}
	if _, err := s.queueSoftwareAction("intrusion-prevention", "install", nil, "1.1.1", "intrusion-retained-version", "admin"); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{IntrusionAppVersion, appcatalog.IntrusionUbuntu26Version} {
		for _, action := range []string{"install", "update"} {
			if _, err := s.queueSoftwareAction("intrusion-prevention", action, nil, version, "intrusion-new-unbound-"+version+"-"+action, "admin"); err == nil {
				t.Fatal("signed release accepted an unsigned request", version, action)
			}
		}
	}
}

func TestIntrusion112UpdateRequiresOriginalRegistryBindingAtExecution(t *testing.T) {
	store := testStore(t)
	item := appcatalog.CatalogItem{
		ID: "anti-intrusion", Version: IntrusionAppVersion, SHA256: strings.Repeat("a", 64),
		Provider: "panel-module", Target: "intrusion-prevention",
	}
	key, actor := "intrusion-112-bound-update", ID()
	id, err := store.queueSoftwareActionBound(item.Target, "update", nil, item.Version, key, "admin", store.bindRegistryUpdate(item, item.Target, key, actor))
	if err != nil {
		t.Fatal(err)
	}
	job := Job{ID: id, TargetID: item.Target, Kind: "software_update"}
	if err = store.DB.QueryRow("SELECT payload FROM runtime_jobs WHERE id=?", id).Scan(&job.Payload); err != nil {
		t.Fatal(err)
	}
	if err = store.intrusionUpdateExecutionBinding(job); err != nil {
		t.Fatal(err)
	}
	changed := job
	changed.Payload = strings.Replace(changed.Payload, "null", "{}", 1)
	if err = store.intrusionUpdateExecutionBinding(changed); err == nil {
		t.Fatal("different execution envelope accepted")
	}
	if _, err = store.DB.Exec("DELETE FROM app_registry_update_requests WHERE job_id=?", id); err != nil {
		t.Fatal(err)
	}
	if err = store.intrusionUpdateExecutionBinding(job); err == nil {
		t.Fatal("update without original binding accepted")
	}
}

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
	if SoftwareImplementationVersion("intrusion-prevention") != appcatalog.IntrusionUbuntu26Version || ValidateSoftwareUpdate("intrusion-prevention", IntrusionAppVersion) != nil ||
		ValidateSoftwareUpdate("intrusion-prevention", appcatalog.IntrusionUbuntu26Version) != nil {
		t.Fatal("implementation version missing")
	}
	for _, version := range []string{"1.1", "1.0", "1.1.0-alias", "1.1.1-alias", "1.1.4", "2.0.0"} {
		if ValidateSoftwareUpdate("intrusion-prevention", version) == nil {
			t.Fatal("nonexact version admitted", version)
		}
	}
}

func TestIntrusionReceiptCannotCompleteAnotherSignedVersion(t *testing.T) {
	job := Job{ID: ID()}
	receipt := IntrusionJobReceipt{JobID: job.ID, Action: "update", Version: appcatalog.IntrusionUbuntu26Version,
		State: "committed", PlanSHA256: Hash("exact request")}
	if !validIntrusionJobReceipt(receipt, job, "update", appcatalog.IntrusionUbuntu26Version, nil) {
		t.Fatal("exact signed update receipt refused")
	}
	if validIntrusionJobReceipt(receipt, job, "update", IntrusionAppVersion, nil) {
		t.Fatal("new receipt incorrectly completed an old signed update")
	}
}
