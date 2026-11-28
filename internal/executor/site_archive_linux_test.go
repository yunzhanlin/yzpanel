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

func archiveFixture(t *testing.T, run Command) (*Service, core.Site) {
	t.Helper()
	s := testService(t, run)
	site := core.Site{ID: core.ID(), Name: "archive", Slug: "archive-site", Domain: "archive.example.test", Settings: core.DefaultSiteSettings(core.SiteSettings{})}
	dir := filepath.Join(s.Config.SitesDir, site.ID)
	if e := os.Mkdir(dir, 0755); e != nil {
		t.Fatal(e)
	}
	marker, _ := json.Marshal(map[string]string{"id": site.ID, "domain": site.Domain})
	if e := os.WriteFile(filepath.Join(dir, ".panel-site.json"), marker, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(s.Config.ConfDir, site.ID+".conf"), []byte("server { listen 19101; }\n"), 0644); e != nil {
		t.Fatal(e)
	}
	return s, site
}

func TestArchiveRejectsOtherUnfinishedSiteBeforeWaitingForWriteLock(t *testing.T) {
	for _, source := range []string{"queued", "running", "needs_attention", "orphan-snapshot", "corrupt-receipt", "corrupt-snapshot"} {
		t.Run(source, func(t *testing.T) {
			s := blockedWebService(t, source)
			// This is a different site. A queued workerless request can have no
			// transition snapshot, so same-site and snapshot checks are insufficient.
			in := core.SiteArchiveRequest{Site: core.Site{ID: core.ID()}, JobID: core.ID()}
			body, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			m := http.NewServeMux()
			s.siteArchiveRoutes(m)
			s.mu.Lock()
			defer s.mu.Unlock()
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				m.ServeHTTP(w, httptest.NewRequest("POST", "/v1/sites/"+in.Site.ID+"/archive", bytes.NewReader(body)))
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("archive waited for an unfinished site's write lock")
			}
			if w.Code != 409 || !(strings.Contains(w.Body.String(), "共享 Web") || source == "corrupt-receipt" && strings.Contains(w.Body.String(), "网站执行记录")) {
				t.Fatal(w.Code, w.Body.String())
			}
			var response struct {
				Steps []core.Step `json:"steps"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Steps == nil || len(response.Steps) != 0 {
				t.Fatal("early rejection must report an empty execution list", w.Body.String(), err)
			}
		})
	}
}

func TestCanceledArchiveWaitingForLocksLeavesFilesAndAdmissionAvailable(t *testing.T) {
	for _, held := range []string{"admission", "configuration", "already-canceled"} {
		t.Run(held, func(t *testing.T) {
			s, site := archiveFixture(t, func(context.Context, string, ...string) (string, error) {
				t.Error("canceled archive executed a command")
				return "", nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var release func()
			switch held {
			case "admission":
				s.siteMutationAdmissionMu.Lock()
				release = s.siteMutationAdmissionMu.Unlock
			case "configuration":
				s.mu.Lock()
				release = s.mu.Unlock
			default:
				release = func() {}
				cancel()
			}
			done := make(chan error, 1)
			go func() {
				result, err := s.ArchiveSite(ctx, core.SiteArchiveRequest{Site: site, JobID: core.ID()})
				if !result.Restored || len(result.Steps) != 0 {
					t.Error("canceled archive reported mutation", result)
				}
				done <- err
			}()
			if held != "already-canceled" {
				select {
				case err := <-done:
					release()
					t.Fatal("archive did not wait for the held lock", err)
				case <-time.After(30 * time.Millisecond):
				}
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			case <-time.After(time.Second):
				t.Error("canceled archive kept waiting for locks")
			}
			release()
			for _, path := range []string{filepath.Join(s.Config.ConfDir, site.ID+".conf"), filepath.Join(s.Config.SitesDir, site.ID, ".panel-site.json")} {
				if _, err := os.Stat(path); err != nil {
					t.Fatal("canceled archive moved files", err)
				}
			}
			for _, path := range []string{filepath.Join(filepath.Dir(s.Config.ConfDir), "sites-archive"), filepath.Join(s.Config.SitesDir, ".archives")} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("canceled archive created an archive directory", err)
				}
			}
			check, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			unlock, err := s.lockWebMutationContext(check, true)
			if err != nil {
				t.Fatal("canceled archive leaked a lock", err)
			}
			unlock()
		})
	}
}

func TestArchiveAdmissionHoldsNewSitePublicationUntilMoveFinishes(t *testing.T) {
	entered := make(chan struct{})
	resume := make(chan struct{})
	calls := 0
	s, site := archiveFixture(t, func(context.Context, string, ...string) (string, error) {
		calls++
		if calls == 1 {
			close(entered)
			<-resume
		}
		return "", nil
	})
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	archived := make(chan error, 1)
	go func() {
		_, err := s.ArchiveSite(context.Background(), core.SiteArchiveRequest{Site: site, JobID: core.ID()})
		archived <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(resume)
		t.Fatal("archive did not start")
	}
	queued := make(chan error, 1)
	go func() { _, err := s.enqueueSiteApply(siteApplyInput()); queued <- err }()
	select {
	case err := <-queued:
		close(resume)
		t.Fatal("new site receipt published during archive", err)
	case <-time.After(50 * time.Millisecond):
	}
	items, err := readSiteApplyRecords(s.siteApplyDir())
	close(resume)
	if err != nil || len(items) != 0 {
		t.Fatal("receipt became visible before archive finished", items, err)
	}
	for _, done := range []chan error{archived, queued} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("archive or publication did not finish")
		}
	}
}

func TestArchiveSiteMovesOwnedFilesAndCanReplay(t *testing.T) {
	calls := 0
	s, site := archiveFixture(t, func(_ context.Context, _ string, _ ...string) (string, error) { calls++; return "", nil })
	request := core.SiteArchiveRequest{Site: site, JobID: core.ID()}
	result, e := s.ArchiveSite(context.Background(), request)
	if e != nil || result.Status != "archived" {
		t.Fatal("archive failed", e)
	}
	for _, file := range []string{filepath.Join(filepath.Dir(s.Config.ConfDir), "sites-archive", site.ID+".conf"), filepath.Join(s.Config.SitesDir, ".archives", site.ID, ".panel-site.json")} {
		if _, e := os.Stat(file); e != nil {
			t.Fatal("archive missing", file, e)
		}
	}
	if _, e := os.Stat(filepath.Join(s.Config.ConfDir, site.ID+".conf")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("active config remained")
	}
	if _, e := s.ArchiveSite(context.Background(), request); e != nil {
		t.Fatal("archive replay failed", e)
	}
	if calls != 4 {
		t.Fatal("nginx validate/reload sequence incomplete", calls)
	}
}

func TestArchiveSiteRestoresConfigWhenNginxRejects(t *testing.T) {
	s, site := archiveFixture(t, func(_ context.Context, _ string, _ ...string) (string, error) { return "", errors.New("nginx invalid") })
	if _, e := s.ArchiveSite(context.Background(), core.SiteArchiveRequest{Site: site, JobID: core.ID()}); e == nil {
		t.Fatal("failed Nginx config accepted")
	}
	if _, e := os.Stat(filepath.Join(s.Config.ConfDir, site.ID+".conf")); e != nil {
		t.Fatal("original config not restored", e)
	}
	if _, e := os.Stat(filepath.Join(s.Config.SitesDir, site.ID, ".panel-site.json")); e != nil {
		t.Fatal("site directory moved on failure", e)
	}
}
