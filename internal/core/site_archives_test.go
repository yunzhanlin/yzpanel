package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPHPArchiveFreezesOriginalBindingAndResumesSameAttempt(t *testing.T) {
	s := testStore(t)
	if _, e := s.CreateSite("PHP 归档", "php-archive", ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	create, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(create, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`UPDATE sites SET php_version_id='php-8.4.25',runtime_instance_id=? WHERE id=?`, create.SiteID+"-php-8.4.25", create.SiteID); e != nil {
		t.Fatal(e)
	}
	id, e := s.QueueSiteArchive(create.SiteID, "php-archive.localhost", ID(), "admin")
	if e != nil {
		t.Fatal(e)
	}
	j, e := s.NextJob()
	if e != nil || j.ID != id {
		t.Fatal(j, e)
	}
	site, e := s.Site(j.SiteID)
	if e != nil {
		t.Fatal(e)
	}
	in := ApplyRequest{Operation: "archive", Site: site, JobID: j.ID, Enabled: true}
	saved, e := s.freezeSiteApply(j, in)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Recover(); e != nil {
		t.Fatal(e)
	}
	j, e = s.NextJob()
	if e != nil || j.ID != id {
		t.Fatal(j, e)
	}
	accepted := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ApplyRequest
		if e := json.NewDecoder(r.Body).Decode(&req); e != nil {
			t.Error(e)
		}
		if req.AttemptID != saved.AttemptID || req.Operation != "archive" || req.Site.PHPVersionID != "php-8.4.25" {
			t.Error(req)
		}
		accepted++
		_ = json.NewEncoder(w).Encode(SiteApplyOperation{ID: req.AttemptID, JobID: req.JobID, SiteID: req.Site.ID, State: "succeeded", Result: ApplyResult{Status: "archived"}})
	}))
	defer server.Close()
	ex := &ExecutorClient{Client: server.Client()}
	ex.Client.Transport = rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}
	var out ApplyResult
	if e = ex.ApplySitePersistent(context.Background(), s, j, in, &out); e != nil || out.Status != "archived" || accepted != 1 {
		t.Fatal(out, e, accepted)
	}
	if e = s.Finish(j, out.Status, "", out.Steps); e != nil {
		t.Fatal(e)
	}
	var php string
	if e = s.DB.QueryRow(`SELECT php_version_id FROM site_archives WHERE site_id=?`, j.SiteID).Scan(&php); e != nil || php != "php-8.4.25" {
		t.Fatal(php, e)
	}
}

func TestSiteArchiveReleasesAppBindingAndDomainButKeepsAudit(t *testing.T) {
	s := testStore(t)
	project := ID()
	_, e := s.CreateAppProxySite("博客", "archive-blog", "archive.example.test", project, 18480, "create-archive", "admin")
	if e != nil {
		t.Fatal(e)
	}
	create, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(create, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.QueueSiteArchive(create.SiteID, "wrong.example.test", "archive-one", "admin"); e == nil {
		t.Fatal("wrong confirmation accepted")
	}
	jobID, e := s.QueueSiteArchive(create.SiteID, "archive.example.test", "archive-one", "admin")
	if e != nil {
		t.Fatal(e)
	}
	same, e := s.QueueSiteArchive(create.SiteID, "archive.example.test", "archive-one", "admin")
	if e != nil || same != jobID {
		t.Fatal("archive idempotency failed", e)
	}
	if _, e = s.QueueSiteArchive(create.SiteID, "other.example.test", "archive-one", "admin"); e == nil {
		t.Fatal("changed archive reused key")
	}
	archive, e := s.NextJob()
	if e != nil || archive.ID != jobID {
		t.Fatal("wrong archive job", e)
	}
	if e = s.Finish(archive, "archived", "", nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Site(create.SiteID); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("archived site still directly accessible", e)
	}
	visible, e := s.Sites()
	if e != nil || len(visible) != 0 {
		t.Fatal("archived site remained in list", e)
	}
	if name, e := s.ProjectSiteReference(project); e != nil || name != "" {
		t.Fatal("project binding was not released", name, e)
	}
	var original string
	if e = s.DB.QueryRow(`SELECT original_domain FROM site_archives WHERE site_id=?`, create.SiteID).Scan(&original); e != nil || original != "archive.example.test" {
		t.Fatal("original domain not preserved", e)
	}
	if _, e = s.Job(jobID); e != nil {
		t.Fatal("archive job history lost", e)
	}
	if _, e = s.CreateSiteAtDomain("新博客", "archive-blog", "archive.example.test", "reuse-domain", "admin"); e != nil {
		t.Fatal("domain or slug remained reserved", e)
	}
}

func TestSiteArchiveBlocksDependentBackup(t *testing.T) {
	s := testStore(t)
	_, e := s.CreateSite("备份站", "backup-site", "create-backup", "admin")
	if e != nil {
		t.Fatal(e)
	}
	job, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(job, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	_, e = s.DB.Exec(`INSERT INTO site_backups(id,site_id,format,files,source_bytes,bytes,sha256,created_at) VALUES(?,?,?,?,?,?,?,?)`, ID(), job.SiteID, "zip", 1, 100, 90, Hash("test"), Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.QueueSiteArchive(job.SiteID, "backup-site.localhost", "archive-backup", "admin"); e == nil {
		t.Fatal("dependent backup was ignored")
	}
}
