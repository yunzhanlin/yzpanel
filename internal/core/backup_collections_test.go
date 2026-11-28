package core

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"strings"
	"testing"
)

func mariaBackupTestTargets() (MariaDBDatabase, MariaDBInstance) {
	i := MariaDBInstance{ID: ID(), Name: "backup instance", ReleaseID: "mariadb-11.4.13", Port: 13312, MemoryMB: 256, Status: "running", CreatedAt: Now()}
	d := MariaDBDatabase{ID: ID(), InstanceID: i.ID, Name: "backup_db", Username: "mdb_" + strings.Repeat("a", 20), CreatedAt: Now()}
	return d, i
}

func mariaBackupTestExecutor(t *testing.T, d MariaDBDatabase, i MariaDBInstance, onBackup func(string) (MariaDBBackup, error)) *ExecutorClient {
	t.Helper()
	return &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var out any
		switch r.URL.Path {
		case "/v1/mariadb/databases":
			out = map[string]any{"databases": []MariaDBDatabase{d}}
		case "/v1/mariadb/instances":
			out = map[string]any{"instances": []MariaDBInstance{i}}
		case "/v1/mariadb/databases/" + d.ID + "/backup":
			var in struct {
				ID string `json:"id"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			b, err := onBackup(in.ID)
			if err != nil {
				return nil, err
			}
			out = b
		default:
			t.Fatalf("unexpected route %s", r.URL.Path)
		}
		raw, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
}

func TestMariaDBManualBackupIdentityRegistrationAndRestart(t *testing.T) {
	if len(runtimecatalog.MariaDB()) == 0 {
		t.Skip("official MariaDB binary catalog is x86_64-only")
	}
	s := testStore(t)
	d, i := mariaBackupTestTargets()
	id, err := s.QueueMariaDBBackup(d, i, "manual-backup-key", "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.MariaDBBackupJob(id)
	if err != nil || !ValidID(j.ArtifactID) {
		t.Fatal(j, err)
	}
	if replay, e := s.QueueMariaDBBackup(d, i, "manual-backup-key", "admin"); e != nil || replay != id {
		t.Fatal("queue replay", replay, e)
	}
	other := d
	other.ID = ID()
	if _, e := s.QueueMariaDBBackup(other, i, "manual-backup-key", "admin"); e == nil {
		t.Fatal("cross-target key reuse accepted")
	}
	if _, e := s.QueueMariaDBBackup(d, i, "different-key", "admin"); e == nil {
		t.Fatal("parallel backup accepted")
	}
	var produced MariaDBBackup
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	ex := mariaBackupTestExecutor(t, d, i, func(artifact string) (MariaDBBackup, error) {
		calls++
		if artifact != j.ArtifactID {
			t.Fatal("artifact identity changed")
		}
		if produced.ID == "" {
			produced = MariaDBBackup{ID: artifact, DatabaseID: d.ID, InstanceID: i.ID, DatabaseName: d.Name, Version: "11.4.13", Bytes: 25, SHA256: strings.Repeat("a", 64), CreatedAt: Now()}
		}
		if calls == 1 {
			cancel()
		}
		return produced, nil
	})
	if _, e := s.executeMariaDBBackupJob(ctx, ex, id); e == nil {
		t.Fatal("cancelled result persisted as success")
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	resumed, err := s.MariaDBBackupJob(id)
	if err != nil || resumed.State != "queued" || resumed.ArtifactID != j.ArtifactID {
		t.Fatal("restart lost artifact", resumed, err)
	}
	done, err := s.executeMariaDBBackupJob(context.Background(), ex, id)
	if err != nil || done.State != "succeeded" || done.Backup == nil || *done.Backup != produced {
		t.Fatal(done, err)
	}
	if b, e := s.RegisteredMariaDBBackup(produced.ID); e != nil || b != produced {
		t.Fatal("registry missing", b, e)
	}
	items, err := s.BackupItems()
	if err != nil || len(items) != 1 || items[0].Kind != "mariadb" {
		t.Fatal(items, err)
	}
	if _, err = s.executeMariaDBBackupJob(context.Background(), ex, id); err != nil || calls != 2 {
		t.Fatal("completed replay called executor", calls, err)
	}
}

func TestMariaDBManualBackupRejectsWrongProducerAndRegistryConflict(t *testing.T) {
	if len(runtimecatalog.MariaDB()) == 0 {
		t.Skip("official MariaDB binary catalog is x86_64-only")
	}
	for _, kind := range []string{"wrong_id", "wrong_database", "wrong_version", "bad_hash", "registry_conflict"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			d, i := mariaBackupTestTargets()
			id, e := s.QueueMariaDBBackup(d, i, "key", "admin")
			if e != nil {
				t.Fatal(e)
			}
			job, _ := s.MariaDBBackupJob(id)
			b := MariaDBBackup{ID: job.ArtifactID, DatabaseID: d.ID, InstanceID: i.ID, DatabaseName: d.Name, Version: "11.4.13", Bytes: 25, SHA256: strings.Repeat("a", 64), CreatedAt: Now()}
			switch kind {
			case "wrong_id":
				b.ID = ID()
			case "wrong_database":
				b.DatabaseID = ID()
			case "wrong_version":
				b.Version = "11.4.12"
			case "bad_hash":
				b.SHA256 = strings.Repeat("z", 64)
			case "registry_conflict":
				_, e = s.DB.Exec(`INSERT INTO mariadb_registered_backups VALUES(?,?,?,?,?,?,?,?,?,?)`, b.ID, d.ID, i.ID, d.Name, i.Name, i.ReleaseID, 999, strings.Repeat("b", 64), b.CreatedAt, "manual")
				if e != nil {
					t.Fatal(e)
				}
			}
			ex := mariaBackupTestExecutor(t, d, i, func(string) (MariaDBBackup, error) { return b, nil })
			_, _ = s.executeMariaDBBackupJob(context.Background(), ex, id)
			failed, e := s.MariaDBBackupJob(id)
			if e != nil || failed.State != "failed" || failed.Backup != nil {
				t.Fatal("invalid producer succeeded", failed, e)
			}
		})
	}
}

func TestBackupCollectionSiteChildReplayPinsAndScopeChange(t *testing.T) {
	s := testStore(t)
	create, err := s.CreateSite("collection site", "collection-site", "create-key", "admin")
	if err != nil {
		t.Fatal(err)
	}
	var sid string
	if err = s.DB.QueryRow(`SELECT site_id FROM jobs WHERE id=?`, create).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	s.DB.Exec(`UPDATE jobs SET state='succeeded' WHERE id=?`, create)
	s.DB.Exec(`UPDATE sites SET status='running' WHERE id=?`, sid)

	// Empty MariaDB inventory is served separately to avoid treating zero IDs as resources.
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		raw := `{"databases":[],"instances":[]}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})}}
	items, err := s.collectionInventory(context.Background(), ex)
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	id, err := s.QueueBackupCollection(items, "collection-key", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if again, e := s.QueueBackupCollection(items, "collection-key", "admin"); e != nil || again != id {
		t.Fatal(again, e)
	}
	if err = s.advanceBackupCollection(context.Background(), ex, id); err != nil {
		t.Fatal(err)
	}
	c, _ := s.BackupCollection(id)
	m := c.Members[0]
	if !ValidID(m.ChildJobID) || !ValidID(m.ArtifactID) {
		t.Fatal(m)
	}
	// Simulate Core losing the member-link update after the child transaction.
	s.DB.Exec(`UPDATE backup_collection_members SET child_job_id='',artifact_id='',state='pending' WHERE collection_id=?`, id)
	if err = s.advanceBackupCollection(context.Background(), ex, id); err != nil {
		t.Fatal(err)
	}
	c, _ = s.BackupCollection(id)
	if c.Members[0].ChildJobID != m.ChildJobID || c.Members[0].ArtifactID != m.ArtifactID {
		t.Fatal("replay created new child", c)
	}
	job, err := s.NextSiteBackupJob()
	if err != nil {
		t.Fatal(err)
	}
	b := SiteBackup{ID: m.ArtifactID, SiteID: sid, Format: "zip", Files: 1, SourceBytes: 10, Bytes: 30, SHA256: strings.Repeat("a", 64), CreatedAt: Now()}
	if err = s.FinishSiteBackupJob(job, b, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.advanceBackupCollection(context.Background(), ex, id); err != nil {
		t.Fatal(err)
	}
	if err = s.advanceBackupCollection(context.Background(), ex, id); err != nil {
		t.Fatal(err)
	}
	c, _ = s.BackupCollection(id)
	if c.State != "succeeded" || c.Completed != 1 {
		t.Fatal(c)
	}
	if pinned, e := s.BackupArtifactPinned("site", b.ID); e != nil || !pinned {
		t.Fatal("artifact unpinned", e)
	}
	s.DB.Exec(`UPDATE backup_collections SET state='running' WHERE id=?`, id)
	if _, err = s.DB.Exec(`UPDATE sites SET settings_revision=settings_revision+1 WHERE id=?`, sid); err != nil {
		t.Fatal(err)
	}
	if err = s.advanceBackupCollection(context.Background(), ex, id); err != nil {
		t.Fatal(err)
	}
	c, _ = s.BackupCollection(id)
	if c.State != "failed" {
		t.Fatal("scope change ignored", c)
	}
	s.DB.Exec(`UPDATE backup_collections SET state='cancelled' WHERE id=?`, id)
	if pinned, e := s.BackupArtifactPinned("site", b.ID); e != nil || pinned {
		t.Fatal("cancel did not release pin", e)
	}
}
