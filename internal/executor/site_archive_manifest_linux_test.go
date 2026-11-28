//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPHPArchivePermanentManifestSurvivesTransactionPruning(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	result, e := archiveSubmit(s, in)
	if e != nil || result.Status != "archived" {
		t.Fatal(result, e)
	}
	tr, e := s.siteArchiveTransaction(in)
	if e != nil || tr == nil {
		t.Fatal(e)
	}
	if e = s.removeSiteArchiveTransaction(in.AttemptID); e != nil {
		t.Fatal(e)
	}
	items, e := readSiteArchiveManifests(s.siteArchiveManifestDir())
	if e != nil || len(items) != 1 || items[0].SHA != tr.record.SHA || string(items[0].Binding.Data) != string(tr.record.Binding.Data) || items[0].Request.Site.PHPVersionID != in.Site.PHPVersionID {
		t.Fatal(items, e)
	}
	if exists(filepath.Join(s.siteArchiveTransactionDir(), in.AttemptID+".json")) || m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal("prune restarted pool or left the disposable snapshot")
	}
	refs, e := siteArchiveRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID)
	if e != nil || len(refs) != 1 || refs[0].Kind != "site_archive" || refs[0].ID != in.Site.ID {
		t.Fatal("permanent archive lost PHP reference", refs, e)
	}
	if e = tr.verifyFiles(true); e != nil {
		t.Fatal(e)
	}
}

func TestPHPArchiveLegacyCommittedSnapshotPromotedBeforePruning(t *testing.T) {
	s, in, _ := archivePHPFixture(t)
	if _, e := archiveSubmit(s, in); e != nil {
		t.Fatal(e)
	}
	// Represent an archive committed by M159 before permanent manifests existed.
	if e := os.Remove(filepath.Join(s.siteArchiveManifestDir(), in.Site.ID+".json")); e != nil {
		t.Fatal(e)
	}
	refs, e := siteArchiveRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID)
	if e != nil || len(refs) != 1 || refs[0].Kind != "site_archive_transaction" {
		t.Fatal(refs, e)
	}
	if e = s.removeSiteArchiveTransaction(in.AttemptID); e != nil {
		t.Fatal(e)
	}
	refs, e = siteArchiveRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID)
	if e != nil || len(refs) != 1 || refs[0].Kind != "site_archive" {
		t.Fatal(refs, e)
	}
}

func TestPHPArchiveManifestFailureKeepsArchivedTargetUntilForwardRecovery(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	if e := os.Mkdir(s.siteArchiveManifestDir(), 0700); e != nil {
		t.Fatal(e)
	}
	foreign := filepath.Join(s.siteArchiveManifestDir(), "unknown.json")
	if e := os.WriteFile(foreign, []byte("unknown"), 0600); e != nil {
		t.Fatal(e)
	}
	result, e := archiveSubmit(s, in)
	if e == nil || result.Restored || result.Status != "needs_attention" || m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal(result, e, m.states)
	}
	tr, e := s.siteArchiveTransaction(in)
	if e != nil || tr == nil || tr.record.Phase != "retaining" {
		t.Fatal(tr, e)
	}
	if e = tr.verifyFiles(true); e != nil {
		t.Fatal(e)
	}
	if e = s.siteArchiveGlobalGuard(""); e == nil {
		t.Fatal("unfinished permanent retention did not block shared writes")
	}
	if e = os.Remove(foreign); e != nil {
		t.Fatal(e)
	}
	result, e, found := s.recoverSiteOperation(in)
	if !found || e != nil || result.Status != "archived" || result.Restored || m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal(result, e, found, m.states)
	}
	if e = s.siteArchiveGlobalGuard(""); e != nil {
		t.Fatal(e)
	}
}

func TestPHPArchiveCommittedReconciliationNeverReopensArchivedPool(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	if _, e := archiveSubmit(s, in); e != nil {
		t.Fatal(e)
	}
	old := s.Config.Run
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" {
			return "", errors.New("shared nginx reload fault")
		}
		return old(ctx, bin, args...)
	}
	result, e, found := s.recoverSiteOperation(in)
	if !found || e == nil || result.Restored || result.Status != "needs_attention" || m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal("committed archive reopened through compensation", result, e, found, m.states)
	}
	tr, e := s.siteArchiveTransaction(in)
	if e != nil || tr == nil || tr.record.Phase != "committed" || tr.verifyFiles(true) != nil {
		t.Fatal(tr, e)
	}
	s.Config.Run = old
	result, e, found = s.recoverSiteOperation(in)
	if !found || e != nil || result.Status != "archived" {
		t.Fatal(result, e, found)
	}
}

func TestPHPArchiveForeignManifestBlocksPruningAndRuntimeRemoval(t *testing.T) {
	for _, fault := range []string{"digest", "phase", "permissions", "symlink", "different-archive"} {
		t.Run(fault, func(t *testing.T) {
			s, in, _ := archivePHPFixture(t)
			if _, e := archiveSubmit(s, in); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(s.siteArchiveManifestDir(), in.Site.ID+".json")
			items, e := readSiteArchiveManifests(s.siteArchiveManifestDir())
			if e != nil || len(items) != 1 {
				t.Fatal(items, e)
			}
			v := items[0]
			switch fault {
			case "digest":
				v.Config = []byte("foreign")
			case "phase":
				v.Phase = "restored"
			case "permissions":
				if e = os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e = os.Rename(path, path+".copy"); e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(path+".copy", path); e != nil {
					t.Fatal(e)
				}
			case "different-archive":
				v.Request.JobID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				v.SHA = archiveSnapshotHash(v)
			}
			if fault != "permissions" && fault != "symlink" {
				b, _ := json.Marshal(v)
				if e = os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e = s.removeSiteArchiveTransaction(in.AttemptID); e == nil || !exists(filepath.Join(s.siteArchiveTransactionDir(), in.AttemptID+".json")) {
				t.Fatal("prune discarded the only trustworthy snapshot", e)
			}
			if fault != "different-archive" {
				if _, e = siteArchiveRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID); e == nil {
					t.Fatal("invalid permanent manifest allowed reference inventory")
				}
			}
		})
	}
}
