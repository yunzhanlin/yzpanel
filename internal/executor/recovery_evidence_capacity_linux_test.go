//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// This is the existing control-backup cipher and an inert file restore, not
// the separate age recovery-set KDF or an installed/native recovery journey.
func TestRecoveryEvidenceDenseAuthenticatedHistoryRoundTrip(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private dense history recovery")
	}
	ctx := context.Background()
	source, _ := systemIntrusionHistoryFixture(t)
	for group := 0; group < 30; group++ {
		dir := filepath.Join(source.Config.StateDir, intrusionFactoryRetiredDirectory, fmt.Sprintf("bucket-%02d-%s", group, strings.Repeat("b", 64)))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for item := 0; item < 100; item++ {
			name := fmt.Sprintf("%03d-%s.json", item, strings.Repeat("x", 100))
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	fixture := recoveryTestSnapshot(t, "")
	sources := []systemSource{}
	for name, data := range map[string][]byte{"panel.db": fixture.files["var/lib/panel/panel.db"], "credential-key": bytes.Repeat([]byte{42}, 32)} {
		p := filepath.Join(source.Config.SystemRoot, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, systemSource{"var/lib/panel/" + name, p})
	}
	history, err := source.captureSystemIntrusionHistory(ctx)
	if err != nil || len(history.Sources) != 3001 || len(history.History.Pins) > systemIntrusionHistoryPinMax {
		t.Fatal("source capture did not admit bounded history", len(history.Sources), err)
	}
	sources, err = appendSystemIntrusionHistorySources(sources, history)
	if err != nil {
		t.Fatal(err)
	}
	plain, manifest, err := makeSystemArchiveWithIntrusionHistory(sources, 52, history.History, func([]systemServiceSpec) (systemServiceObservation, error) {
		return serviceTestObservation(t, map[string][]byte{}), nil
	})
	if err != nil {
		t.Fatal("accepted source did not produce valid archive", err)
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil || len(manifestBytes) > systemRestoreManifestMax {
		t.Fatal("source manifest outside original admission", len(manifestBytes), err)
	}
	cipher, err := encryptSystemBundle(plain, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifySystemBundle(cipher, restoreTestPass)
	if err != nil || !reflect.DeepEqual(v.manifest.IntrusionHistory, history.History) {
		t.Fatal("authenticated source provenance lost", err)
	}
	files, evidence, err := buildRecoveryEvidencePlan(ctx, v)
	if err != nil || len(files) != 3002 {
		t.Fatal("dense recovery plan", len(files), err)
	}
	raw, err := json.Marshal(evidence)
	if err != nil || len(raw) <= 1<<20 {
		t.Fatal("fixture does not cover the original receipt mismatch", len(raw), err)
	}
	t.Logf("source manifest=%d bytes pins=%d; derived evidence manifest=%d bytes files=%d", len(manifestBytes), len(history.History.Pins), len(raw), len(files))
	base, _ := backupRecoveryDirectory(t)
	if err = publishRecoveryEvidence(ctx, base, files, evidence); err != nil {
		t.Fatal("valid authenticated source cannot publish inert evidence", err)
	}
	if err = verifyRecoveryEvidenceFiles(ctx, base, files, evidence); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(base, systemIntrusionHistoryPrefix+"source-index.json"))
	var observed systemIntrusionHistory
	if err != nil || json.Unmarshal(index, &observed) != nil || !reflect.DeepEqual(&observed, history.History) {
		t.Fatal("origin index truncated or changed", err)
	}
	after, err := source.captureSystemIntrusionHistory(ctx)
	if err != nil || !sameSystemIntrusionHistory(history, after) {
		t.Fatal("evidence restore changed source history", err)
	}
}
