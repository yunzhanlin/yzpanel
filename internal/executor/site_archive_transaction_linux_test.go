//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func archivePHPFixture(t *testing.T) (*Service, core.ApplyRequest, *bindingPoolModel) {
	t.Helper()
	s, site := archiveFixture(t, nil)
	site.Status = "running"
	site.PHPVersionID = "php-8.4.25"
	s.Config.SystemRoot = workerCgroupTestRoot(t)
	if e := os.Mkdir(filepath.Join(s.Config.SystemRoot, "sys/fs/cgroup/system.slice/system-panel\\x2dphp.slice"), 0700); e != nil {
		t.Fatal(e)
	}
	m := &bindingPoolModel{old: poolUnit(site), states: map[string]phpPoolIntent{poolUnit(site): {true, true}}}
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == "/usr/sbin/nginx" || bin == "/usr/bin/systemctl" && len(args) == 2 && args[0] == "reload" && args[1] == "nginx" {
			return "", nil
		}
		return m.run(ctx, bin, args...)
	}
	s.Config.RunWait = m.mutate
	path := filepath.Join(s.Config.SystemRoot, phpConfigRoot, "bindings", site.ID+".json")
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(site)
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	return s, core.ApplyRequest{Operation: "archive", AttemptID: core.ID(), JobID: core.ID(), Site: site, Enabled: true}, m
}
func archiveSubmit(s *Service, in core.ApplyRequest) (core.ApplyResult, error) {
	return s.ArchiveSite(context.Background(), core.SiteArchiveRequest{AttemptID: in.AttemptID, JobID: in.JobID, Site: in.Site})
}
func TestPHPArchiveStopsPoolRemovesBindingAndRetainsOwnedDirectory(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	result, e := archiveSubmit(s, in)
	if e != nil || result.Status != "archived" || m.states[m.old] != (phpPoolIntent{}) {
		t.Fatal(result, e, m.states)
	}
	tr, e := s.siteArchiveTransaction(in)
	if e != nil || tr == nil || tr.record.Phase != "committed" {
		t.Fatal(tr, e)
	}
	if e = tr.verifyTarget(context.Background()); e != nil {
		t.Fatal(e)
	}
	if exists(tr.binding()) || exists(tr.config()) || exists(tr.directory()) || !exists(tr.archivedDirectory()) {
		t.Fatal("archive left an active path")
	}
	result, e = archiveSubmit(s, in)
	if e != nil || result.Status != "archived" {
		t.Fatal("same attempt did not reconcile committed archive", result, e)
	}
}
func TestPHPArchiveStopFailuresRestoreOriginalIntentAndNeverClaimArchived(t *testing.T) {
	for _, fault := range []string{"stop-partial", "disable-partial", "stop-lies", "restore-fails"} {
		t.Run(fault, func(t *testing.T) {
			s, in, m := archivePHPFixture(t)
			m.fault = fault
			result, e := archiveSubmit(s, in)
			if e == nil || result.Status == "archived" {
				t.Fatal(result, e)
			}
			tr, te := s.siteArchiveTransaction(in)
			if te != nil || tr == nil {
				t.Fatal(te)
			}
			if fault == "restore-fails" {
				if result.Restored || result.Status != "needs_attention" || tr.record.Phase == "restored" {
					t.Fatal("unproven recovery claimed restored", result, tr.record.Phase)
				}
				return
			}
			if !result.Restored || result.Status != "running" || m.states[m.old] != (phpPoolIntent{true, true}) || tr.record.Phase != "restored" {
				t.Fatal(result, m.states, tr.record.Phase)
			}
			if e = tr.verifyFiles(false); e != nil {
				t.Fatal(e)
			}
			if e = tr.checkBinding(false); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestPHPArchiveNginxReloadFailureKeepsRecoveryGuardUntilExplicitRecovery(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	original := s.Config.Run
	bad := true
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bad && bin == "/usr/bin/systemctl" && args[0] == "reload" {
			return "", errors.New("reload failed")
		}
		return original(ctx, bin, args...)
	}
	result, e := archiveSubmit(s, in)
	if e == nil || result.Restored || result.Status != "needs_attention" {
		t.Fatal(result, e)
	}
	if m.states[m.old] != (phpPoolIntent{true, true}) {
		t.Fatal("pool not restored before failed reload")
	}
	if e = s.siteArchiveGlobalGuard(""); e == nil {
		t.Fatal("orphan recovery guard missing")
	}
	bad = false
	result, e, found := s.recoverSiteOperation(in)
	if !found || e == nil || !result.Restored || result.Status != "running" {
		t.Fatal(result, e, found)
	}
	if e = s.siteArchiveGlobalGuard(""); e != nil {
		t.Fatal(e)
	}
}
func TestPHPArchiveRestartReconcilesEveryInterruptedMoveWithoutReplay(t *testing.T) {
	for _, stage := range []string{"prepared", "pool-stopped", "config-moved", "directory-moved", "binding-removed", "retaining", "committed"} {
		t.Run(stage, func(t *testing.T) {
			s, in, m := archivePHPFixture(t)
			tr, e := s.prepareSiteArchive(context.Background(), in)
			if e != nil {
				t.Fatal(e)
			}
			if stage != "prepared" {
				if e = tr.phase("publishing"); e != nil {
					t.Fatal(e)
				}
				if e = s.retirePHPPool(context.Background(), in.Site); e != nil {
					t.Fatal(e)
				}
			}
			if stage == "config-moved" || stage == "directory-moved" || stage == "binding-removed" || stage == "retaining" || stage == "committed" {
				if e = archiveRename(tr.config(), tr.archivedConfig()); e != nil {
					t.Fatal(e)
				}
			}
			if stage == "directory-moved" || stage == "binding-removed" || stage == "retaining" || stage == "committed" {
				if e = archiveRename(tr.directory(), tr.archivedDirectory()); e != nil {
					t.Fatal(e)
				}
			}
			if stage == "binding-removed" || stage == "retaining" || stage == "committed" {
				if e = os.Remove(tr.binding()); e != nil {
					t.Fatal(e)
				}
			}
			if stage == "committed" || stage == "retaining" {
				tr.record.Result = core.ApplyResult{Status: "archived", Steps: []core.Step{}}
				if e = tr.phase(stage); e != nil {
					t.Fatal(e)
				}
			}
			now := core.Now()
			record := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "running", CreatedAt: now, UpdatedAt: now}, Request: in, RequestSHA: siteApplyHash(in)}
			if e = s.saveSiteApply(record); e != nil {
				t.Fatal(e)
			}
			fresh := New(s.Config)
			if e = fresh.StartSiteApplyOperations(); e != nil {
				t.Fatal(e)
			}
			op := waitArchiveReceipt(t, fresh, in.AttemptID)
			if stage == "committed" || stage == "retaining" {
				if op.State != "succeeded" || op.Result.Status != "archived" || m.states[m.old] != (phpPoolIntent{}) {
					t.Fatal(op, m.states)
				}
				return
			}
			if op.State != "failed" || !op.Result.Restored || op.Result.Status != "running" || m.states[m.old] != (phpPoolIntent{true, true}) {
				t.Fatal(op, m.states)
			}
			tr, e = fresh.siteArchiveTransaction(in)
			if e != nil || tr.record.Phase != "restored" {
				t.Fatal(tr, e)
			}
			if e = tr.verifyFiles(false); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func waitArchiveReceipt(t *testing.T, s *Service, id string) core.SiteApplyOperation {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		op, e := s.siteApplyOperation(id)
		if e != nil {
			t.Fatal(e)
		}
		if !siteApplyPending(op.State) {
			return op
		}
		if time.Now().After(deadline) {
			t.Fatal("archive receipt remained pending")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestPHPArchiveRecoveryRefusesForeignChangesBeforeAnyCompensation(t *testing.T) {
	for _, fault := range []string{"config-content", "config-inode", "directory-inode", "marker", "binding", "duplicate-config", "linked-config", "snapshot-hash"} {
		t.Run(fault, func(t *testing.T) {
			s, in, m := archivePHPFixture(t)
			tr, e := s.prepareSiteArchive(context.Background(), in)
			if e != nil {
				t.Fatal(e)
			}
			if e = tr.phase("publishing"); e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "config-content":
				e = os.WriteFile(tr.config(), []byte("foreign config"), 0644)
			case "config-inode":
				if e = os.Rename(tr.config(), tr.config()+".old"); e == nil {
					e = os.WriteFile(tr.config(), tr.record.Config, 0644)
				}
			case "directory-inode":
				if e = os.Rename(tr.directory(), tr.directory()+".old"); e == nil {
					e = os.Mkdir(tr.directory(), 0755)
				}
			case "marker":
				e = os.WriteFile(filepath.Join(tr.directory(), ".panel-site.json"), []byte("foreign marker"), 0600)
			case "binding":
				e = os.WriteFile(tr.binding(), []byte("foreign binding"), 0600)
			case "duplicate-config":
				e = os.WriteFile(tr.archivedConfig(), tr.record.Config, 0644)
			case "linked-config":
				if e = os.Remove(tr.config()); e == nil {
					e = os.Symlink(tr.binding(), tr.config())
				}
			case "snapshot-hash":
				p := filepath.Join(s.siteArchiveTransactionDir(), in.AttemptID+".json")
				b, _ := os.ReadFile(p)
				b = bytes.Replace(b, []byte(`"pool_active":true`), []byte(`"pool_active":false`), 1)
				e = os.WriteFile(p, b, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := len(m.commands)
			result, e, found := s.recoverSiteOperation(in)
			if !found || e == nil || result.Restored || len(m.commands) != before {
				t.Fatal("foreign change was overwritten or recovery claimed", result, e, found, m.commands)
			}
			if e = s.siteArchiveGlobalGuard(""); e == nil {
				t.Fatal("invalid recovery lost global protection")
			}
		})
	}
}
func TestPHPArchivePersistentReceiptOutlivesCanceledSubmission(t *testing.T) {
	s, in, _ := archivePHPFixture(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	original := s.Config.Run
	once := false
	s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin == "/usr/sbin/nginx" && !once {
			once = true
			close(entered)
			<-resume
			if ctx.Err() != nil {
				t.Error("canceled submit canceled accepted archive")
			}
		}
		return original(ctx, bin, args...)
	}
	if e := s.StartSiteApplyOperations(); e != nil {
		t.Fatal(e)
	}
	m := http.NewServeMux()
	s.siteApplyOperationRoutes(m)
	b, _ := json.Marshal(in)
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "/v1/site-apply-operations", bytes.NewReader(b)).WithContext(ctx)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	cancel()
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("archive did not start")
	}
	op, e := s.siteApplyOperation(in.AttemptID)
	if e != nil || op.State != "running" {
		t.Fatal(op, e)
	}
	close(resume)
	op = waitArchiveReceipt(t, s, in.AttemptID)
	if op.State != "succeeded" || op.Result.Status != "archived" {
		t.Fatal(op)
	}
}
func TestPHPArchiveSynchronousRouteRejectsBeforeLongStop(t *testing.T) {
	s, in, m := archivePHPFixture(t)
	mux := http.NewServeMux()
	s.siteArchiveRoutes(mux)
	b, _ := json.Marshal(core.SiteArchiveRequest{Site: in.Site, JobID: in.JobID, AttemptID: in.AttemptID})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/sites/"+in.Site.ID+"/archive", bytes.NewReader(b)))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "持久") || len(m.commands) != 0 {
		t.Fatal(w.Code, w.Body.String(), m.commands)
	}
}
