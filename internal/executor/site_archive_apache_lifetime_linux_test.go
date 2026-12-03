//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestApacheArchiveSnapshotRejectsUnsupportedFormat(t *testing.T) {
	tr, r, _ := apacheArchiveSnapshotFixture(t, true, true)
	if err := tr.prepareApacheSnapshot(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(tr.record.Apache)
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	fields["format"] = apacheArchivePublishedFormat + 1
	b, _ = json.Marshal(fields)
	if err := json.Unmarshal(b, tr.record.Apache); err != nil {
		t.Fatal(err)
	}
	if tr.validApacheSnapshot() || archiveApacheSnapshotShape(tr.record) {
		t.Fatal("unknown Apache snapshot format was accepted")
	}
}

func TestApacheArchiveSnapshotRejectsPeerDirectorySymlink(t *testing.T) {
	tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
	peer := tr.record.Request.Sites[1]
	dir := filepath.Join(tr.s.Config.SitesDir, peer.ID)
	foreign := filepath.Join(t.TempDir(), "foreign-peer")
	if err := os.Rename(dir, foreign); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, dir); err != nil {
		t.Fatal(err)
	}
	if err := tr.prepareApacheSnapshot(context.Background(), r); err == nil {
		t.Fatal("peer site-directory symlink was followed during preparation")
	}
	if len(m.calls) != 0 || exists(tr.apacheStageDir()) {
		t.Fatal("unsafe peer changed service or staging state", m.calls)
	}
}

func TestApacheArchiveSnapshotRejectsSymlinkAboveManagedRoot(t *testing.T) {
	for _, name := range []string{"website-root-parent", "apache-root-parent"} {
		t.Run(name, func(t *testing.T) {
			tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
			path := tr.s.Config.SitesDir
			if name == "apache-root-parent" {
				path = filepath.Dir(tr.s.Config.ApacheSiteConfig)
			}
			// Place the leaf under an additional ordinary parent, then replace
			// that parent. The leaf itself still appears ordinary to Lstat.
			parent := filepath.Join(t.TempDir(), "managed")
			if err := os.Mkdir(parent, 0755); err != nil {
				t.Fatal(err)
			}
			leaf := filepath.Join(parent, "leaf")
			if err := os.Rename(path, leaf); err != nil {
				t.Fatal(err)
			}
			if name == "apache-root-parent" {
				tr.s.Config.ApacheSiteConfig = filepath.Join(leaf, "httpd.conf")
			} else {
				tr.s.Config.SitesDir = leaf
			}
			foreign := filepath.Join(t.TempDir(), "foreign-parent")
			if err := os.Rename(parent, foreign); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(foreign, parent); err != nil {
				t.Fatal(err)
			}
			if err := tr.prepareApacheSnapshot(context.Background(), r); err == nil {
				t.Fatal("symlinked ancestor admitted snapshot preparation")
			}
			// No mutation commands; reading original unit state is harmless.
			for _, call := range m.calls {
				if call != "is-active" && call != "is-enabled" {
					t.Fatal("unsafe ancestor changed the service", m.calls)
				}
			}
			if exists(tr.apacheStageDir()) {
				t.Fatal("unsafe ancestor created a staging directory")
			}
		})
	}
}

func TestApacheArchivePreparationFailureCleansOnlyKnownStage(t *testing.T) {
	// This entry point resolves the actual installed runtime. Render the
	// fixture with that same reviewed release, without fabricating a ledger.
	release, err := apacheRelease()
	if err != nil {
		t.Skip("requires a genuinely installed reviewed Apache runtime", err)
	}
	for _, fault := range []string{"changed-binding", "journal-parent-mode", "journal-parent-file"} {
		t.Run(fault, func(t *testing.T) {
			tr, _, m := apacheArchiveSnapshotFixtureForRelease(t, true, true, release)
			original, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			if fault == "journal-parent-file" {
				if err := os.WriteFile(tr.s.siteArchiveTransactionDir(), []byte("foreign parent"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if fault == "journal-parent-mode" {
				if err := os.Mkdir(tr.s.siteArchiveTransactionDir(), 0755); err != nil {
					t.Fatal(err)
				}
			} else {
				base := tr.s.Config.Run
				tr.s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
					out, err := base(ctx, bin, args...)
					if bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "is-enabled" {
						if err := os.MkdirAll(filepath.Dir(tr.binding()), 0700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(tr.binding(), []byte(`{"foreign":true}`), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return out, err
				}
			}
			if _, err := tr.s.prepareSiteArchive(context.Background(), tr.record.Request); err == nil {
				t.Fatal("preparation unexpectedly succeeded")
			} else {
				t.Logf("preparation refusal: %v", err)
			}
			if fault == "journal-parent-file" {
				// ENOTDIR is uncertain journal state, not proved absence. Keep
				// both our recovery material and the unrelated parent file.
				foreign, _ := os.ReadFile(tr.s.siteArchiveTransactionDir())
				if !exists(tr.apacheStageFile()) || !bytes.Equal(foreign, []byte("foreign parent")) {
					t.Fatal("uncertain journal state lost its recovery material")
				}
			} else if exists(tr.apacheStageDir()) {
				t.Fatal("known unjournaled candidate remained despite proved journal absence")
			}
			after, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			if !bytes.Equal(original, after) || !m.active || !m.enabled {
				t.Fatal("preparation cleanup changed the original state")
			}
		})
	}
}

func terminalApacheArchiveFixture(t *testing.T, restored bool) (*siteArchiveTransition, *archiveApacheUnitModel) {
	t.Helper()
	tr, r, m := apacheArchiveSnapshotFixture(t, true, true)
	prepareApacheArchiveFixture(t, tr, r)
	if restored {
		m.refuseValidation = true
	}
	result, err := tr.publish(context.Background())
	if restored && (err == nil || !result.Restored || tr.record.Phase != "restored") || !restored && (err != nil || result.Status != "archived") {
		t.Fatal(result, err, tr.record.Phase)
	}
	return tr, m
}

func TestApacheArchiveStagePruningPreservesCurrentConfigAndRetainedEvidence(t *testing.T) {
	for _, phase := range []string{"committed", "restored"} {
		t.Run(phase, func(t *testing.T) {
			tr, m := terminalApacheArchiveFixture(t, phase == "restored")
			sha := tr.record.SHA
			manifest := filepath.Join(tr.s.siteArchiveManifestDir(), tr.record.Request.Site.ID+".json")
			before, _ := os.ReadFile(manifest)
			current := []byte("ordinary later website configuration must remain byte exact\n")
			if err := os.WriteFile(tr.s.Config.ApacheSiteConfig, current, 0640); err != nil {
				t.Fatal(err)
			}
			m.calls = nil
			if err := tr.s.removeSiteArchiveTransaction(tr.record.Request.AttemptID); err != nil {
				t.Fatal(err)
			}
			if exists(tr.apacheStageDir()) || len(m.calls) != 0 {
				t.Fatal("terminal cleanup retained stage or changed a service", m.calls)
			}
			after, _ := os.ReadFile(tr.s.Config.ApacheSiteConfig)
			if !bytes.Equal(current, after) {
				t.Fatal("historical pruning replaced the current shared config")
			}
			if phase == "committed" {
				after, _ := os.ReadFile(manifest)
				items, err := readSiteArchiveManifests(tr.s.siteArchiveManifestDir())
				if !bytes.Equal(before, after) || err != nil || len(items) != 1 || items[0].SHA != sha || !exists(tr.archivedDirectory()) || !exists(tr.archivedConfig()) {
					t.Fatal("retained archive evidence changed during pruning", err)
				}
			}
			if err := tr.s.removeSiteArchiveTransaction(tr.record.Request.AttemptID); err != nil {
				t.Fatal("prune was not idempotent", err)
			}
		})
	}
}

func TestApacheArchiveStagePruningRejectsForeignMaterialBeforeUnlink(t *testing.T) {
	for _, fault := range []string{"extra-file", "changed-bytes", "same-bytes-new-inode", "file-symlink", "directory-symlink", "same-directory-new-inode", "permissions", "missing-stage"} {
		t.Run(fault, func(t *testing.T) {
			tr, m := terminalApacheArchiveFixture(t, false)
			journal := filepath.Join(tr.s.siteArchiveTransactionDir(), tr.record.Request.AttemptID+".json")
			before, _ := os.ReadFile(journal)
			switch fault {
			case "extra-file":
				if err := os.WriteFile(filepath.Join(tr.apacheStageDir(), "foreign.txt"), []byte("retain me"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-bytes":
				if err := os.WriteFile(tr.apacheStageFile(), []byte("changed"), 0640); err != nil {
					t.Fatal(err)
				}
			case "same-bytes-new-inode":
				if err := os.Rename(tr.apacheStageFile(), filepath.Join(t.TempDir(), "keep-original")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tr.apacheStageFile(), tr.record.Apache.Original, 0640); err != nil {
					t.Fatal(err)
				}
			case "file-symlink":
				old := filepath.Join(t.TempDir(), "keep-original")
				if err := os.Rename(tr.apacheStageFile(), old); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(old, tr.apacheStageFile()); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				old := filepath.Join(t.TempDir(), "keep-stage")
				if err := os.Rename(tr.apacheStageDir(), old); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(old, tr.apacheStageDir()); err != nil {
					t.Fatal(err)
				}
			case "same-directory-new-inode":
				old := filepath.Join(t.TempDir(), "keep-stage")
				if err := os.Rename(tr.apacheStageDir(), old); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(tr.apacheStageDir(), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(old, "exchange.conf"), tr.apacheStageFile()); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(tr.apacheStageFile(), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-stage":
				if err := os.Rename(tr.apacheStageDir(), filepath.Join(t.TempDir(), "keep-stage")); err != nil {
					t.Fatal(err)
				}
			}
			m.calls = nil
			if err := tr.s.removeSiteArchiveTransaction(tr.record.Request.AttemptID); err == nil {
				t.Fatal("foreign staging material was pruned")
			}
			after, _ := os.ReadFile(journal)
			if !bytes.Equal(before, after) || len(m.calls) != 0 || !exists(tr.archivedDirectory()) {
				t.Fatal("rejection changed the journal, service or retained website")
			}
		})
	}
}

func TestApacheArchiveStagePruningRecoversDurablePartialCleanup(t *testing.T) {
	for _, stage := range []string{"removing", "file-unlinked", "directory-removed", "removed"} {
		t.Run(stage, func(t *testing.T) {
			tr, _ := terminalApacheArchiveFixture(t, false)
			sha := tr.record.SHA
			tr.record.ApacheCleanup = "removing"
			if err := tr.phase(tr.record.Phase); err != nil {
				t.Fatal(err)
			}
			if stage != "removing" {
				if err := os.Remove(tr.apacheStageFile()); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "directory-removed" || stage == "removed" {
				if err := os.Remove(tr.apacheStageDir()); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "removed" {
				tr.record.ApacheCleanup = "removed"
				if err := tr.phase(tr.record.Phase); err != nil {
					t.Fatal(err)
				}
			}
			fresh := New(tr.s.Config)
			if err := fresh.removeSiteArchiveTransaction(tr.record.Request.AttemptID); err != nil {
				t.Fatal(err)
			}
			items, err := readSiteArchiveManifests(fresh.siteArchiveManifestDir())
			if err != nil || len(items) != 1 || items[0].SHA != sha || exists(tr.apacheStageDir()) {
				t.Fatal("partial cleanup lost retained evidence", err)
			}
		})
	}
}

func TestApacheArchiveStagePruningDoesNotDeleteRecreatedCompletedStage(t *testing.T) {
	tr, _ := terminalApacheArchiveFixture(t, false)
	if err := tr.pruneApacheStage(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(tr.apacheStageDir(), 0700); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(tr.apacheStageDir(), "new-owner.txt")
	if err := os.WriteFile(unknown, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := New(tr.s.Config).removeSiteArchiveTransaction(tr.record.Request.AttemptID); err == nil {
		t.Fatal("recreated stage was admitted")
	}
	if !exists(unknown) {
		t.Fatal("unknown recreated material was deleted")
	}
}

func TestApacheArchiveStagePruningRequiresTerminalJournal(t *testing.T) {
	tr, r, _ := apacheArchiveSnapshotFixture(t, true, true)
	prepareApacheArchiveFixture(t, tr, r)
	if err := tr.pruneApacheStage(); err == nil {
		t.Fatal("pending stage was pruned")
	}
	if !exists(tr.apacheStageFile()) {
		t.Fatal("pending recovery file disappeared")
	}
	tr.record.ApacheCleanup = "removing"
	if archiveApacheSnapshotShape(tr.record) {
		t.Fatal("pending cleanup shape was accepted")
	}
	if err := tr.s.removeSiteArchiveTransaction(tr.record.Request.AttemptID); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending journal was removed", err)
	}
}
