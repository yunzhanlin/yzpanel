//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHardeningNewPendingBlocksLegacyMutationWithoutAutomaticRecovery(t *testing.T) {
	f, plan := hardeningJournalFixturePlan(t, "", "baseline")
	raw, err := f.s.hardeningJournalPrepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.s.lockSecurityRecovery(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.legacyAdmission(); err != nil {
		t.Fatal("legacy journal incorrectly reinterpreted", err)
	}
	if err := tx.admission(); err == nil {
		t.Fatal("new pending did not block legacy mutation")
	}
	tx.close()
	before := hardeningGuardTree(t, f.s.Config.SystemRoot)
	page := f.s.securityRecoveryPage()
	if !page.Blocked || page.State != "pending" || page.Current == nil || page.Current.ID != plan.ID {
		t.Fatal("pending hidden from panel", page)
	}
	if !reflect.DeepEqual(before, hardeningGuardTree(t, f.s.Config.SystemRoot)) || f.writes != 0 {
		t.Fatal("read-only page changed private evidence or kernel")
	}
	_, again, err := f.s.hardeningJournalPending()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("original pending changed", err)
	}
}

func TestHardeningCompatibilityPreservesLegacyInterruptedReceipt(t *testing.T) {
	s, _ := interruptedHardeningFixture(t)
	original := securityTestReceipt(t, s)
	before := hardeningGuardTree(t, s.Config.SystemRoot)
	if release, err := s.lockHardeningCompatibility(); err == nil {
		release()
		t.Fatal("legacy unfinished receipt admitted new handler")
	}
	if !reflect.DeepEqual(before, hardeningGuardTree(t, s.Config.SystemRoot)) {
		t.Fatal("new admission changed legacy evidence")
	}
	if err := recoverTestSecurity(t, s); err != nil {
		t.Fatal("legacy independent recovery regressed", err)
	}
	after := securityTestReceipt(t, s)
	if after.ID != original.ID || after.Phase != "restored" {
		t.Fatal("legacy identity/decision lost", after)
	}
	release, err := s.lockHardeningCompatibility()
	if err != nil {
		t.Fatal("closed legacy receipt blocks new handler", err)
	}
	release()
}

func TestHardeningMalformedOrLinkedPendingStaysBlockedAndUnchanged(t *testing.T) {
	for _, kind := range []string{"corrupt", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := newHardeningFixture(t)
			path := filepath.Join(f.s.Config.SecurityDir, hardeningPendingName)
			if kind == "corrupt" {
				if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				target := filepath.Join(f.s.Config.SystemRoot, "operator-original")
				if err := os.WriteFile(target, []byte("untouched\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			before := hardeningGuardTree(t, f.s.Config.SystemRoot)
			if err := f.s.hardeningPendingAdmission(); err == nil {
				t.Fatal("unverifiable pending admitted changes")
			}
			page := f.s.securityRecoveryPage()
			if !page.Blocked || page.State != "unavailable" {
				t.Fatal("unverifiable pending was hidden", page)
			}
			if !reflect.DeepEqual(before, hardeningGuardTree(t, f.s.Config.SystemRoot)) || f.writes != 0 {
				t.Fatal("unsafe original was repaired/recovered")
			}
		})
	}
}

func TestHardeningJournalIndependentClosedGrammarRejectsAmbiguousAuthority(t *testing.T) {
	_, plan := hardeningJournalFixturePlan(t, "", "baseline")
	raw, err := hardeningJournalEncode(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hardeningJournalDecode(raw); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]string{
		"duplicate":         strings.Replace(string(raw), `"format": 1`, `"format": 1, "format": 1`, 1),
		"escaped-duplicate": strings.Replace(string(raw), `"format": 1`, `"format": 1, "for\u006dat": 1`, 1),
		"case-alias":        strings.Replace(string(raw), `"format":`, `"Format":`, 1),
		"nested-duplicate":  strings.Replace(string(raw), `"exists": false`, `"exists": false, "Exists": false`, 1),
		"foreign-path":      strings.Replace(string(raw), `"name": "current"`, `"name": "current", "path": "/etc/passwd"`, 1),
		"trailing":          string(raw) + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			if changed == string(raw) {
				t.Fatal("fixture mutation did not match")
			}
			if _, err := hardeningJournalDecode([]byte(changed)); err == nil {
				t.Fatal("ambiguous private authority accepted")
			}
		})
	}
}
