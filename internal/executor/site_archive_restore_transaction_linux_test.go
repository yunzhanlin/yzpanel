//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func normalRestoreFixture(t *testing.T, php bool, source string, intent phpPoolIntent, enabled bool) (*Service, core.ApplyRequest, *bindingPoolModel) {
	t.Helper()
	var s *Service
	var old core.ApplyRequest
	var model *bindingPoolModel
	if php {
		s, old, model = archivePHPFixture(t)
		archivePreviewRuntimeFixture(t, s, old.Site.PHPVersionID)
		model.states[model.old] = intent
	} else {
		var site core.Site
		s, site = archiveFixture(t, func(context.Context, string, ...string) (string, error) { return "", nil })
		s.Config.SystemRoot = t.TempDir()
		old = core.ApplyRequest{Operation: "archive", AttemptID: core.ID(), JobID: core.ID(), Site: site}
	}
	old.Site.Status = "stopped"
	if enabled {
		old.Site.Status = "running"
	}
	old.Enabled = enabled
	old.Site.RuntimeInstanceID = core.PHPInstanceID(old.Site)
	if php {
		b, _ := json.Marshal(old.Site)
		if err := os.WriteFile(filepath.Join(s.Config.SystemRoot, phpConfigRoot, "bindings", old.Site.ID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := archiveSubmit(s, old); err != nil {
		t.Fatal(err)
	}
	if source == "legacy_transaction" {
		if err := os.Remove(filepath.Join(s.siteArchiveManifestDir(), old.Site.ID+".json")); err != nil {
			t.Fatal(err)
		}
	}
	sources, err := s.trustedSiteArchiveSources()
	if err != nil {
		t.Fatal(err)
	}
	v := sources[old.Site.ID].record
	in := core.ApplyRequest{Operation: "restore_archive", AttemptID: core.ID(), JobID: core.ID(), Site: v.Request.Site, Enabled: v.Request.Enabled, ArchiveRestore: &core.ArchiveRestoreIntent{Source: source, SnapshotSHA: v.SHA, SourceJobID: old.JobID, SourceAttempt: old.AttemptID, PoolActive: v.PoolActive, PoolEnabled: v.PoolEnabled}}
	if !core.ValidSiteArchiveRestoreRequest(in) {
		t.Fatal("invalid test fixture", in)
	}
	return s, in, model
}
func normalRestorePrepare(t *testing.T, s *Service, in core.ApplyRequest) *siteArchiveRestoreTransition {
	t.Helper()
	tr, err := s.prepareSiteArchiveRestore(context.Background(), in)
	if err != nil || tr == nil {
		t.Fatal(err)
	}
	return tr
}
func normalRestoreACK(t *testing.T, tr *siteArchiveRestoreTransition) {
	t.Helper()
	state := "succeeded"
	if tr.record.Error != "" {
		state = "failed"
	}
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: tr.record.Request.AttemptID, JobID: tr.record.Request.JobID, SiteID: tr.record.Request.Site.ID, State: state, Result: tr.record.Result, Error: tr.record.Error}, Request: tr.record.Request, RequestSHA: siteApplyHash(tr.record.Request)}
	expected := core.SiteApplyAcknowledgement{JobID: v.JobID, SiteID: v.SiteID, RequestSHA: v.RequestSHA, ReceiptSHA: core.SiteApplyReceiptSHA(siteApplyReceipt(v)), State: state}
	if err := tr.acknowledge(v, expected); err != nil {
		t.Fatal(err)
	}
}
func TestNormalArchiveRestoreMovesOriginalIdentityPreservesPoolAndRearchives(t *testing.T) {
	for _, source := range []string{"manifest", "legacy_transaction"} {
		for _, name := range []string{"static-running", "static-stopped", "php-active-boot", "php-active-no-boot", "php-inactive-boot", "php-inactive-no-boot", "php-site-stopped"} {
			t.Run(source+"/"+name, func(t *testing.T) {
				php := name != "static-running" && name != "static-stopped"
				intent := phpPoolIntent{name == "php-active-boot" || name == "php-active-no-boot", name == "php-active-boot" || name == "php-inactive-boot"}
				enabled := name != "static-stopped" && name != "php-site-stopped"
				s, in, model := normalRestoreFixture(t, php, source, intent, enabled)
				tr := normalRestorePrepare(t, s, in)
				original := tr.record.Source
				for _, f := range tr.record.Files {
					from, _ := archiveRestoreSourcePath(s.Config.StateDir, in, f.Kind)
					id, err := archiveIdentity(from, false)
					if err != nil || id != f.Identity {
						t.Fatal("preparation changed source identity", err)
					}
				}
				result, err := tr.publish(context.Background())
				if err != nil || result.Status != in.Site.Status || result.Restored || tr.record.Phase != "awaiting_core" {
					t.Fatal(result, err, tr.record.Phase)
				}
				if err = tr.verifyLiveReadOnly(context.Background()); err != nil {
					t.Fatal(err)
				}
				if php && model.states[model.old] != intent {
					t.Fatal("original activity/autostart intent changed", model.states)
				}
				if err = s.siteArchiveRestoreGlobalGuard(""); err == nil {
					t.Fatal("guard released before acknowledgement")
				}
				if err = s.removeSiteArchiveTransaction(in.ArchiveRestore.SourceAttempt); err != nil {
					t.Fatal("old receipt cleanup resurrected consumed evidence", err)
				}
				normalRestoreACK(t, tr)
				if err = s.sharedSiteOperationsGuard(); err != nil {
					t.Fatal(err)
				}
				rearchive := core.ApplyRequest{Operation: "archive", AttemptID: core.ID(), JobID: core.ID(), Site: in.Site, Enabled: in.Enabled}
				if result, err = archiveSubmit(s, rearchive); err != nil || result.Status != "archived" {
					t.Fatal("restore/rearchive cycle failed", result, err)
				}
				sources, err := s.trustedSiteArchiveSources()
				if err != nil || sources[in.Site.ID].record.SHA == original.SHA || sources[in.Site.ID].record.Request.AttemptID != rearchive.AttemptID {
					t.Fatal("new archive collided with or reused old evidence", sources, err)
				}
				fresh := New(s.Config)
				old, err := fresh.siteArchiveRestoreTransaction(in)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = old.recover(context.Background()); err != nil {
					t.Fatal("old finalized receipt replay failed", err)
				}
				if exists(old.archive().directory()) || exists(old.archive().config()) {
					t.Fatal("old finalized restore reopened a newer archive")
				}
			})
		}
	}
}
func TestNormalArchiveRestoreRestartBeforeCommitReturnsToArchive(t *testing.T) {
	for _, stage := range []string{"prepared", "restoring", "directory", "binding", "pool", "config", "compensating"} {
		t.Run(stage, func(t *testing.T) {
			s, in, model := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
			tr := normalRestorePrepare(t, s, in)
			a := tr.archive()
			if stage != "prepared" {
				if err := tr.phase("restoring"); err != nil {
					t.Fatal(err)
				}
			}
			if stage != "prepared" && stage != "restoring" {
				if err := archiveRename(a.archivedDirectory(), a.directory()); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "binding" || stage == "pool" || stage == "config" || stage == "compensating" {
				if err := archiveRename(tr.privateBinding(), a.binding()); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "pool" || stage == "config" || stage == "compensating" {
				if err := s.restorePHPPool(context.Background(), in.Site, phpPoolIntent{true, true}); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "config" || stage == "compensating" {
				if err := archiveRename(a.archivedConfig(), a.config()); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "compensating" {
				if err := tr.phase("compensating"); err != nil {
					t.Fatal(err)
				}
			}
			fresh := New(s.Config)
			reopened, err := fresh.siteArchiveRestoreTransaction(in)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reopened.recover(context.Background())
			if err == nil || !result.Restored || result.Status != "archived" || reopened.record.Phase != "compensated" || model.states[model.old] != (phpPoolIntent{}) {
				t.Fatal(result, err, model.states)
			}
			if err = reopened.archive().verifyArchivedReadOnly(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err = reopened.sourceLocations(); err != nil {
				t.Fatal(err)
			}
			if err = fresh.siteArchiveRestoreGlobalGuard(""); err == nil {
				t.Fatal("compensated result was not protected until ACK")
			}
			normalRestoreACK(t, reopened)
			if err = fresh.siteArchiveRestoreGlobalGuard(""); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestNormalArchiveRestoreReloadFailureCompensatesAndRetainsEvidence(t *testing.T) {
	s, in, model := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
	tr := normalRestorePrepare(t, s, in)
	original := s.Config.Run
	fault := true
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if fault && bin == "/usr/bin/systemctl" && args[0] == "reload" {
			fault = false
			return "", errors.New("injected reload failure")
		}
		return original(ctx, bin, args...)
	}
	result, err := tr.publish(context.Background())
	if err == nil || !result.Restored || result.Status != "archived" || model.states[model.old] != (phpPoolIntent{}) {
		t.Fatal(result, err, model.states)
	}
	if err = tr.archive().verifyArchivedReadOnly(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = tr.consumeSources(); err == nil {
		t.Fatal("compensation consumed original archive sources")
	}
}
func TestNormalArchiveRestoreForeignReplacementStopsBeforeCompensation(t *testing.T) {
	for _, fault := range []string{"config-bytes", "config-inode", "directory-inode", "marker", "binding-bytes", "binding-inode", "duplicate-config", "linked-config"} {
		t.Run(fault, func(t *testing.T) {
			s, in, model := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
			tr := normalRestorePrepare(t, s, in)
			if err := tr.phase("restoring"); err != nil {
				t.Fatal(err)
			}
			a := tr.archive()
			var err error
			switch fault {
			case "config-bytes":
				err = os.WriteFile(a.archivedConfig(), []byte("foreign config"), 0644)
			case "config-inode":
				if err = os.Rename(a.archivedConfig(), a.archivedConfig()+".old"); err == nil {
					err = os.WriteFile(a.archivedConfig(), tr.record.Source.Config, 0644)
				}
			case "directory-inode":
				if err = os.Rename(a.archivedDirectory(), a.archivedDirectory()+".old"); err == nil {
					err = os.Mkdir(a.archivedDirectory(), 0755)
				}
			case "marker":
				err = os.WriteFile(filepath.Join(a.archivedDirectory(), ".panel-site.json"), []byte("foreign marker"), 0600)
			case "binding-bytes":
				err = os.WriteFile(tr.privateBinding(), []byte("foreign binding"), 0600)
			case "binding-inode":
				if err = os.Rename(tr.privateBinding(), tr.privateBinding()+".old"); err == nil {
					err = os.WriteFile(tr.privateBinding(), tr.record.Source.Binding.Data, 0600)
				}
			case "duplicate-config":
				err = os.WriteFile(a.config(), tr.record.Source.Config, 0644)
			case "linked-config":
				if err = os.Rename(a.archivedConfig(), a.archivedConfig()+".old"); err == nil {
					err = os.Symlink(a.archivedConfig()+".old", a.archivedConfig())
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			commands := len(model.commands)
			result, err := tr.recover(context.Background())
			if err == nil || result.Restored || result.Status != "needs_attention" || len(model.commands) != commands {
				t.Fatal(result, err, model.commands)
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("foreign-change refusal wrote product state")
			}
		})
	}
}

func normalRestoreLiveBeforeCommit(t *testing.T, tr *siteArchiveRestoreTransition) {
	t.Helper()
	a := tr.archive()
	if err := tr.phase("restoring"); err != nil {
		t.Fatal(err)
	}
	if err := archiveRename(a.archivedDirectory(), a.directory()); err != nil {
		t.Fatal(err)
	}
	if tr.record.Source.Binding.Exists {
		if err := archiveRename(tr.privateBinding(), a.binding()); err != nil {
			t.Fatal(err)
		}
	}
	if tr.record.Request.Site.PHPVersionID != "" {
		if err := tr.s.restorePHPPool(context.Background(), tr.record.Request.Site, phpPoolIntent{tr.record.Source.PoolActive, tr.record.Source.PoolEnabled}); err != nil {
			t.Fatal(err)
		}
	}
	if err := archiveRename(a.archivedConfig(), a.config()); err != nil {
		t.Fatal(err)
	}
	if err := tr.verifyLiveReadOnly(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr.record.Result = core.ApplyResult{Status: tr.record.Request.Site.Status, Steps: []core.Step{{Time: core.Now(), Message: "test commit point"}}}
	if err := tr.phase("committing"); err != nil {
		t.Fatal(err)
	}
}
func TestNormalArchiveRestoreRestartDuringSourceConsumptionReconcilesForward(t *testing.T) {
	for _, stage := range []string{"committing", "consuming", "first-source", "both-sources", "awaiting-core"} {
		t.Run(stage, func(t *testing.T) {
			s, in, model := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, false}, true)
			tr := normalRestorePrepare(t, s, in)
			normalRestoreLiveBeforeCommit(t, tr)
			if stage != "committing" {
				if err := os.MkdirAll(tr.sourceHistoryDir(), 0700); err != nil {
					t.Fatal(err)
				}
				if err := tr.phase("consuming"); err != nil {
					t.Fatal(err)
				}
				pairs, err := tr.sourceLocations()
				if err != nil {
					t.Fatal(err)
				}
				for i, pair := range pairs {
					if stage == "consuming" || stage == "first-source" && i > 0 {
						break
					}
					if err = archiveRename(pair[0], pair[1]); err != nil {
						t.Fatal(err)
					}
				}
				if stage == "awaiting-core" {
					if err = tr.phase("awaiting_core"); err != nil {
						t.Fatal(err)
					}
				}
			}
			fresh := New(s.Config)
			reopened, err := fresh.siteArchiveRestoreTransaction(in)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reopened.recover(context.Background())
			if err != nil || result.Status != "running" || result.Restored || reopened.record.Phase != "awaiting_core" || model.states[model.old] != (phpPoolIntent{true, false}) {
				t.Fatal(result, err, model.states)
			}
			for _, f := range reopened.record.Files {
				id, err := archiveIdentity(filepath.Join(reopened.sourceHistoryDir(), f.Kind+".json"), false)
				if err != nil || id != f.Identity {
					t.Fatal("history did not preserve original inode", err)
				}
			}
			refs, err := siteArchiveRestoreRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID)
			if err != nil || len(refs) != 1 {
				t.Fatal("runtime protection lost during consumption", refs, err)
			}
			normalRestoreACK(t, reopened)
			refs, err = siteArchiveRestoreRuntimeReferences(s.Config.StateDir, in.Site.PHPVersionID)
			if err != nil || len(refs) != 0 {
				t.Fatal("finalized runtime protection not released", refs, err)
			}
		})
	}
}
func TestNormalArchiveRestoreSourceReplacementBlocksAllConsumption(t *testing.T) {
	for _, fault := range []string{"source-bytes", "source-inode", "duplicate-history", "history-link", "unexpected-manifest"} {
		t.Run(fault, func(t *testing.T) {
			kind := "manifest"
			if fault == "unexpected-manifest" {
				kind = "legacy_transaction"
			}
			s, in, _ := normalRestoreFixture(t, true, kind, phpPoolIntent{true, true}, true)
			tr := normalRestorePrepare(t, s, in)
			normalRestoreLiveBeforeCommit(t, tr)
			if err := os.MkdirAll(tr.sourceHistoryDir(), 0700); err != nil {
				t.Fatal(err)
			}
			f := tr.record.Files[0]
			from, _ := archiveRestoreSourcePath(s.Config.StateDir, in, f.Kind)
			var err error
			switch fault {
			case "source-bytes":
				err = os.WriteFile(from, []byte("foreign"), 0600)
			case "source-inode":
				if err = os.Rename(from, from+".old"); err == nil {
					err = os.WriteFile(from, f.Data, 0600)
				}
			case "duplicate-history":
				err = os.WriteFile(filepath.Join(tr.sourceHistoryDir(), f.Kind+".json"), f.Data, 0600)
			case "history-link":
				if err = os.Rename(tr.sourceHistoryDir(), tr.sourceHistoryDir()+".old"); err == nil {
					err = os.Symlink(tr.sourceHistoryDir()+".old", tr.sourceHistoryDir())
				}
			case "unexpected-manifest":
				path, _ := archiveRestoreSourcePath(s.Config.StateDir, in, "manifest")
				err = os.WriteFile(path, f.Data, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			if err = tr.consumeSources(); err == nil {
				t.Fatal("foreign source accepted")
			}
			if !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("invalid source consumption changed another source")
			}
			if tr.record.Phase != "committing" {
				t.Fatal("guard was relaxed after unverified source", tr.record.Phase)
			}
		})
	}
}
func TestNormalArchiveRestoreBadJournalAndPhaseCannotReleaseProtection(t *testing.T) {
	for _, fault := range []string{"digest", "source-request", "source-bytes", "duplicate-kind", "binding-identity", "phase", "result", "unknown-field", "trailing-json", "mode", "linked-journal"} {
		t.Run(fault, func(t *testing.T) {
			s, in, _ := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
			tr := normalRestorePrepare(t, s, in)
			path := filepath.Join(s.siteArchiveRestoreDir(), in.AttemptID+".json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			v := tr.record
			switch fault {
			case "digest":
				v.SHA = core.Hash("wrong")
			case "source-request":
				v.Source.Request.Site.Domain = "foreign.example.test"
				v.SHA = archiveRestoreHash(v)
			case "source-bytes":
				v.Files[0].Data = []byte("wrong")
				v.SHA = archiveRestoreHash(v)
			case "duplicate-kind":
				v.Files[1].Kind = v.Files[0].Kind
				v.SHA = archiveRestoreHash(v)
			case "binding-identity":
				v.BindingIdentity = archiveFileIdentity{}
				v.SHA = archiveRestoreHash(v)
			case "phase":
				v.Phase = "unlocked"
			case "result":
				v.Phase = "awaiting_core"
				v.Result.Status = "archived"
			case "unknown-field":
				var fields map[string]any
				_ = json.Unmarshal(b, &fields)
				fields["ignore_guard"] = true
				b, _ = json.Marshal(fields)
			case "trailing-json":
				b = append(b, []byte(" {}")...)
			case "mode":
				err = os.Chmod(path, 0644)
			case "linked-journal":
				if err = os.Rename(path, path+".old"); err == nil {
					err = os.Symlink(path+".old", path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault != "mode" && fault != "linked-journal" {
				if fault != "unknown-field" && fault != "trailing-json" {
					b, _ = json.Marshal(v)
				}
				if err = os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = readSiteArchiveRestores(s.siteArchiveRestoreDir()); err == nil {
				t.Fatal("corrupt restore journal accepted")
			}
			if err = s.sharedSiteOperationsGuard(); err == nil {
				t.Fatal("corrupt journal released shared mutation guard")
			}
		})
	}
}
func TestNormalArchiveRestoreAdmissionAndIdempotencyStayClosedToConflicts(t *testing.T) {
	s, in, _ := normalRestoreFixture(t, false, "manifest", phpPoolIntent{}, true)
	result, err := s.restoreArchivedSite(context.Background(), in)
	if err != nil || result.Status != "running" {
		t.Fatal(result, err)
	}
	tr, err := s.siteArchiveRestoreTransaction(in)
	if err != nil {
		t.Fatal(err)
	}
	other := in
	other.AttemptID = core.ID()
	other.JobID = core.ID()
	if _, err = s.restoreArchivedSite(context.Background(), other); err == nil {
		t.Fatal("second attempt bypassed unacknowledged restore")
	}
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	ordinary := core.ApplyRequest{AttemptID: core.ID(), JobID: core.ID(), Site: core.Site{ID: core.ID()}}
	if _, err = s.enqueueSiteApply(ordinary); err == nil {
		t.Fatal("ordinary queue admitted a writer while restore was unacknowledged")
	}
	items, err := readSiteApplyRecords(s.siteApplyDir())
	if err != nil || len(items) != 0 {
		t.Fatal("blocked admission published a new request", items, err)
	}
	changed := in
	changed.Site.Name = "changed"
	if _, err = s.siteArchiveRestoreTransaction(changed); err == nil {
		t.Fatal("same attempt changed frozen request")
	}
	normalRestoreACK(t, tr)
	if err = tr.phase("prepared"); err == nil {
		t.Fatal("finalized restore replayed backwards")
	}
}

func TestNormalArchiveRestoreRejectsBadAcknowledgementWithoutReleasingGuard(t *testing.T) {
	for _, fault := range []string{"job", "site", "request-sha", "receipt-sha", "state", "result", "request", "error"} {
		t.Run(fault, func(t *testing.T) {
			s, in, _ := normalRestoreFixture(t, false, "manifest", phpPoolIntent{}, true)
			tr := normalRestorePrepare(t, s, in)
			if _, err := tr.publish(context.Background()); err != nil {
				t.Fatal(err)
			}
			v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "succeeded", Result: tr.record.Result}, Request: in, RequestSHA: siteApplyHash(in)}
			ack := core.SiteApplyAcknowledgement{JobID: in.JobID, SiteID: in.Site.ID, RequestSHA: v.RequestSHA, ReceiptSHA: core.SiteApplyReceiptSHA(siteApplyReceipt(v)), State: "succeeded"}
			switch fault {
			case "job":
				ack.JobID = core.ID()
			case "site":
				ack.SiteID = core.ID()
			case "request-sha":
				ack.RequestSHA = core.Hash("different request")
			case "receipt-sha":
				ack.ReceiptSHA = core.Hash("different receipt")
			case "state":
				ack.State = "failed"
			case "result":
				v.Result.Status = "archived"
				ack.ReceiptSHA = core.SiteApplyReceiptSHA(siteApplyReceipt(v))
			case "request":
				v.Request.Site.Name = "different site"
				v.RequestSHA = siteApplyHash(v.Request)
				ack.RequestSHA = v.RequestSHA
				ack.ReceiptSHA = core.SiteApplyReceiptSHA(siteApplyReceipt(v))
			case "error":
				v.Error = "different error"
				ack.ReceiptSHA = core.SiteApplyReceiptSHA(siteApplyReceipt(v))
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			if err := tr.acknowledge(v, ack); err == nil {
				t.Fatal("bad acknowledgement accepted")
			}
			if tr.record.Phase != "awaiting_core" || !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("bad acknowledgement changed phase or journal")
			}
			if err := s.siteArchiveRestoreGlobalGuard(""); err == nil {
				t.Fatal("bad acknowledgement released guard")
			}
			normalRestoreACK(t, tr)
		})
	}
}
