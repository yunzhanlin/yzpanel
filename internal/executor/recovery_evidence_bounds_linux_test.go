//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryEvidenceDerivedBoundsKeepLegacyBytes(t *testing.T) {
	m := recoveryEvidenceManifest{Format: "panel-recovery-evidence-v1", Scope: "inert-source-machine-history-not-executable-recovery", SnapshotSHA256: strings.Repeat("a", 64), Entries: []recoveryEvidenceEntry{{Path: "etc/panel/history.json", SHA256: hardeningJournalDigest(nil), Bytes: 0, Reason: "source-lock-placeholder"}}}
	old, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := marshalRecoveryEvidenceManifest(m)
	if err != nil || !bytes.Equal(old, got) {
		t.Fatal("legacy receipt bytes/name would change", err)
	}
	m.Entries[0].Reason = strings.Repeat("x", recoveryEvidenceReasonMax)
	if _, err = marshalRecoveryEvidenceManifest(m); err != nil {
		t.Fatal("bounded printable reason refused", err)
	}
	if recoveryEvidenceManifestMax != systemRestoreManifestMax+systemRestoreEntryMax*128+4096 {
		t.Fatal("receipt budget no longer derives from original source limits")
	}
}

func TestRecoveryEvidenceDerivedBoundsRejectBeforeAnyPublication(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private evidence preflight")
	}
	for _, kind := range []string{"entry-count", "reason-length", "reason-control", "reason-escape", "reason-unicode", "manifest-bytes"} {
		t.Run(kind, func(t *testing.T) {
			base, _ := backupRecoveryDirectory(t)
			sentinel := filepath.Join(base, "original")
			if err := os.WriteFile(sentinel, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(sentinel)
			if err != nil {
				t.Fatal(err)
			}
			m := recoveryEvidenceManifest{Format: "panel-recovery-evidence-v1", Scope: "inert-source-machine-history-not-executable-recovery", SnapshotSHA256: strings.Repeat("a", 64), Entries: []recoveryEvidenceEntry{{Reason: "known-ascii"}}}
			switch kind {
			case "entry-count":
				m.Entries = make([]recoveryEvidenceEntry, systemRestoreEntryMax+2)
			case "reason-length":
				m.Entries[0].Reason = strings.Repeat("x", recoveryEvidenceReasonMax+1)
			case "reason-control":
				m.Entries[0].Reason = "code\n"
			case "reason-escape":
				m.Entries[0].Reason = `code"`
			case "reason-unicode":
				m.Entries[0].Reason = "代码"
			case "manifest-bytes":
				m.Scope = strings.Repeat("x", recoveryEvidenceManifestMax)
			}
			if _, err = marshalRecoveryEvidenceManifest(m); err == nil {
				t.Fatal("invalid receipt accepted")
			}
			if err = publishRecoveryEvidence(context.Background(), base, map[string][]byte{"etc/panel/new.json": []byte("must not publish")}, m); err == nil {
				t.Fatal("invalid receipt published")
			}
			if err = verifyRecoveryEvidenceFiles(context.Background(), base, nil, m); err == nil {
				t.Fatal("verifier accepted receipt publisher rejects")
			}
			entries, err := os.ReadDir(base)
			after, se := os.Lstat(sentinel)
			raw, re := os.ReadFile(sentinel)
			if err != nil || se != nil || re != nil || len(entries) != 1 || entries[0].Name() != "original" || !os.SameFile(before, after) || before.ModTime() != after.ModTime() || string(raw) != "preserve" {
				t.Fatal("rejected plan changed destination", err, se, re)
			}
		})
	}
}
