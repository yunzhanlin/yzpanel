//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalArchiveRestoreFPMPreflightUsesPrivateArchivedPathsWithoutPublishing(t *testing.T) {
	for _, fault := range []string{"", "syntax", "replaced", "linked-directory", "missing-public"} {
		t.Run(fault, func(t *testing.T) {
			s, in, _ := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
			archived := filepath.Join(s.Config.SitesDir, ".archives", in.Site.ID)
			public := filepath.Join(archived, "public")
			if err := os.MkdirAll(public, 0750); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(s.Config.StateDir, "site-archive-php-preflight")
			if fault == "linked-directory" {
				if err := os.Symlink(t.TempDir(), dir); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "missing-public" {
				if err := os.Remove(public); err != nil {
					t.Fatal(err)
				}
			}
			calls, candidate := 0, ""
			s.Config.Run = func(_ context.Context, bin string, args ...string) (string, error) {
				calls++
				if bin != "actual-php-fpm" || len(args) != 5 || args[0] != "-d" || args[1] != "extension=verified.so" || args[2] != "-t" || args[3] != "--fpm-config" {
					t.Fatal("FPM test arguments changed or tried to start a pool", bin, args)
				}
				candidate = args[4]
				st, err := os.Lstat(candidate)
				data, readErr := os.ReadFile(candidate)
				if err != nil || readErr != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || string(data) != phpPoolConfiguration(in.Site, archived) || !strings.Contains(string(data), "chdir = "+public+"\n") {
					t.Fatal("private canonical archived FPM candidate missing", err, readErr)
				}
				if exists(filepath.Join(s.Config.SitesDir, in.Site.ID)) {
					t.Fatal("preflight published the archived directory")
				}
				if fault == "replaced" {
					foreign := filepath.Join(t.TempDir(), "foreign.conf")
					if err := os.WriteFile(foreign, []byte("external"), 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(foreign, candidate); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "syntax" {
					return "", errors.New("actual FPM rejected settings")
				}
				return "", nil
			}
			err := s.archiveRestorePHPConfigTest(context.Background(), in.Site, "actual-php-fpm", []string{"-d", "extension=verified.so"})
			if (err == nil) != (fault == "") {
				t.Fatal("preflight decision", fault, err)
			}
			if fault == "linked-directory" || fault == "missing-public" {
				if calls != 0 {
					t.Fatal("unsafe candidate reached FPM")
				}
			} else if calls != 1 {
				t.Fatal(calls)
			}
			if fault == "replaced" {
				b, err := os.ReadFile(candidate)
				if err != nil || string(b) != "external" {
					t.Fatal("foreign replacement was deleted", err)
				}
			} else if candidate != "" && exists(candidate) {
				t.Fatal("owned temporary FPM candidate remained")
			}
			if exists(filepath.Join(s.Config.SitesDir, in.Site.ID)) {
				t.Fatal("preflight changed original site location")
			}
		})
	}
}

func TestNormalArchiveRestoreNoJournalUnconfirmedQueueRetainsGlobalGuard(t *testing.T) {
	s, in, _ := normalRestoreFixture(t, false, "manifest", phpPoolIntent{}, true)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "needs_attention", Error: "preflight failed before journal", CreatedAt: now, UpdatedAt: now}, Request: in, RequestSHA: siteApplyHash(in)}
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	if err := s.siteArchiveRestoreGlobalGuard(""); err == nil {
		t.Fatal("unproved restore without a journal allowed global writer or update")
	}
	if err := s.siteArchiveRestoreGlobalGuard(in.AttemptID); err != nil {
		t.Fatal("original attempt could not reconcile itself", err)
	}
	v.Acknowledged = true
	// A needs_attention receipt cannot be acknowledged as a terminal result.
	v.State, v.Result.Status, v.Error = "failed", "archived", "verified archive"
	v.Result.Restored = true
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	if err := s.siteArchiveRestoreGlobalGuard(""); err != nil {
		t.Fatal("verified acknowledged terminal attempt retained stale protection", err)
	}
}
