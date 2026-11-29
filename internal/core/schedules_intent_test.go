package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func intentScriptPlan(t *testing.T, s *Store, now time.Time) Schedule {
	t.Helper()
	v, e := s.CreateSchedule(Schedule{Name: "original script", Kind: "admin_script", TargetID: strings.Repeat("0", 32), Script: "echo original\n", TimeoutSeconds: 12, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 1, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestScheduleQueuedRunKeepsConfirmedScript(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 11, 27, 4, 0, 0, 0, time.UTC)
	v := intentScriptPlan(t, s, now)
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	v.Script = "echo changed-after-queue\n"
	v.TimeoutSeconds = 27
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	calls := 0
	client := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var in AdminScriptRequest
		if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
			t.Fatal(e)
		}
		if in.JobID != run.ID || in.Script != "echo original\n" || in.TimeoutSeconds != 12 {
			t.Errorf("queued intent silently changed: %+v", in)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"state":"completed","output":"original"}`))}, nil
	})}}
	if e = s.executeAdminScriptScheduleRun(context.Background(), client, now.Add(2*time.Second)); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal("expected one original execution", calls)
	}
}
func TestScheduleStartedRunKeepsConfirmedTarget(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 11, 27, 4, 0, 0, 0, time.UTC)
	makeSite := func(name, slug string) string {
		job, e := s.CreateSite(name, slug, ID(), "admin")
		if e != nil {
			t.Fatal(e)
		}
		var id string
		if e = s.DB.QueryRow(`SELECT site_id FROM jobs WHERE id=?`, job).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	aID := makeSite("first site", "first-target")
	bID := makeSite("second site", "second-target")
	var e error
	if _, e = s.DB.Exec(`UPDATE sites SET status='running'`); e != nil {
		t.Fatal(e)
	}
	v, e := s.CreateSchedule(Schedule{Name: "original site backup", Kind: "site_backup", TargetID: aID, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 3, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	var artifact string
	if e = s.DB.QueryRow(`SELECT artifact_id FROM schedule_runs WHERE id=?`, run.ID).Scan(&artifact); e != nil {
		t.Fatal(e)
	}
	v.TargetID = bID
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	calls := 0
	client := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var in SiteBackup
		if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
			t.Fatal(e)
		}
		if r.URL.Path != "/v1/sites/"+aID+"/backups" || in.SiteID != aID || in.ID != artifact {
			t.Errorf("started target silently changed: %s %+v", r.URL.Path, in)
		}
		out, _ := json.Marshal(SiteBackup{ID: artifact, SiteID: aID, Format: "zip", SHA256: strings.Repeat("a", 64), Bytes: 5, Files: 1, CreatedAt: Now()})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(out)))}, nil
	})}}
	if e = s.executeSiteScheduleRun(context.Background(), client, now.Add(2*time.Second)); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal("expected original site backup", calls)
	}
}

func scheduleIntentRows(t *testing.T, s *Store) string {
	t.Helper()
	out := ""
	for _, name := range []string{"schedules", "schedule_scripts", "schedule_php_scripts", "schedule_remotes", "schedule_runs", "schedule_run_contexts", "schedule_direct_jobs", "schedule_run_scripts", "schedule_run_php_scripts", "mysql_jobs", "audit_logs"} {
		out += name + monthlySQLRows(t, s.DB, `SELECT * FROM `+name+` ORDER BY rowid`)
	}
	return out
}
func TestScheduleManualOriginalReceiptAndRevision(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	v := intentScriptPlan(t, s, now)
	key := ID()
	run, e := s.QueueManualScheduleRun(v.ID, key, v.Revision, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	for _, state := range []string{"queued", "running", "failed", "succeeded", "skipped"} {
		t.Run(state, func(t *testing.T) {
			if _, e := s.DB.Exec(`UPDATE schedule_runs SET state=? WHERE id=?`, state, run.ID); e != nil {
				t.Fatal(e)
			}
			before := scheduleIntentRows(t, s)
			got, e := s.QueueManualScheduleRun(v.ID, key, v.Revision, "admin", now.Add(time.Hour))
			if e != nil || got.ID != run.ID || got.State != state {
				t.Fatal("original state lost or retried", got, e)
			}
			if scheduleIntentRows(t, s) != before {
				t.Fatal("receipt read rewrote business rows")
			}
		})
	}
	changed := v
	changed.Script = "echo later\n"
	updated, e := s.UpdateSchedule(v.ID, changed, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	before := scheduleIntentRows(t, s)
	if got, e := s.QueueManualScheduleRun(v.ID, key, v.Revision, "admin", now); e != nil || got.ID != run.ID {
		t.Fatal("later plan blocks original receipt", got, e)
	}
	for _, bad := range []struct {
		id, key, actor string
		revision       int64
	}{{v.ID, key, "other-admin", v.Revision}, {ID(), key, "admin", v.Revision}, {v.ID, key, "admin", updated.Revision}, {v.ID, ID(), "admin", v.Revision}, {v.ID, "", "admin", v.Revision}} {
		if _, e := s.QueueManualScheduleRun(bad.id, bad.key, bad.revision, bad.actor, now); e == nil {
			t.Fatal("different or stale request accepted", bad)
		}
	}
	if scheduleIntentRows(t, s) != before {
		t.Fatal("rejected intent changed original records")
	}
	if e = s.DeleteSchedule(v.ID, updated.Revision, updated.Name, "admin", now); e != nil {
		t.Fatal(e)
	}
	before = scheduleIntentRows(t, s)
	if got, e := s.QueueManualScheduleRun(v.ID, key, v.Revision, "admin", now); e != nil || got.ID != run.ID {
		t.Fatal("soft deletion hid original receipt", got, e)
	}
	if scheduleIntentRows(t, s) != before {
		t.Fatal("deleted plan receipt was rewritten")
	}
}
func TestScheduleManualConcurrentSameRequestQueuesOnce(t *testing.T) {
	s := testStore(t)
	v := intentScriptPlan(t, s, time.Now())
	key := ID()
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := s.QueueManualScheduleRun(v.ID, key, v.Revision, "admin", time.Now())
			ids <- r.ID
			errs <- e
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	got := ""
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	for id := range ids {
		if got != "" && id != got {
			t.Fatal("duplicate registration", got, id)
		}
		got = id
	}
	for _, table := range []string{"schedule_runs", "schedule_run_contexts"} {
		var n int
		if e := s.DB.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); e != nil || n != 1 {
			t.Fatal(table, n, e)
		}
	}
	var audits int
	if e := s.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='schedule.run'`).Scan(&audits); e != nil {
		t.Fatal(e)
	}
	if audits != 1 {
		t.Fatal("duplicate audit", audits)
	}
}
func TestScheduleMissingOrDamagedContextNeverUsesLaterPlan(t *testing.T) {
	for _, mode := range []string{"queued-missing", "started-missing", "digest", "kind", "target", "script-image"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			now := time.Now()
			v := intentScriptPlan(t, s, now)
			run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
			if e != nil {
				t.Fatal(e)
			}
			if mode != "queued-missing" {
				if e = s.startQueuedScheduleRun(now); e != nil {
					t.Fatal(e)
				}
			}
			var query string
			switch mode {
			case "queued-missing", "started-missing":
				query = `DELETE FROM schedule_run_contexts WHERE run_id=?`
			case "digest":
				query = `UPDATE schedule_run_contexts SET payload_sha256='damaged' WHERE run_id=?`
			case "kind":
				query = `UPDATE schedule_run_contexts SET kind='site_backup' WHERE run_id=?`
			case "target":
				query = `UPDATE schedule_run_contexts SET target_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE run_id=?`
			case "script-image":
				query = `UPDATE schedule_run_scripts SET script='echo unexpected' WHERE run_id=?`
			}
			if _, e = s.DB.Exec(query, run.ID); e != nil {
				t.Fatal(e)
			}
			if mode == "queued-missing" {
				if e = s.startQueuedScheduleRun(now); e != nil {
					t.Fatal(e)
				}
			} else {
				calls := 0
				ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) { calls++; return nil, io.ErrUnexpectedEOF })}}
				_ = s.executeAdminScriptScheduleRun(context.Background(), ex, now)
				_ = s.executeSiteScheduleRun(context.Background(), ex, now)
				if calls != 0 {
					t.Fatal("damaged original context dispatched", calls)
				}
			}
			got, e := s.ScheduleRun(run.ID)
			if e != nil || got.State != "failed" {
				t.Fatal("unverifiable original not failed", got, e)
			}
			var pending int
			if e := s.DB.QueryRow(`SELECT count(*) FROM schedule_direct_jobs WHERE run_id=? AND state='pending'`, run.ID).Scan(&pending); e != nil {
				t.Fatal(e)
			}
			if pending != 0 {
				t.Fatal("failed direct record left pending")
			}
		})
	}
}
func TestScheduleDueContextKeepsOriginalAndAdvancesOnce(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	v := intentScriptPlan(t, s, now)
	due := now.Add(-time.Hour).Unix()
	if _, e := s.DB.Exec(`UPDATE schedules SET next_run_at=? WHERE id=?`, due, v.ID); e != nil {
		t.Fatal(e)
	}
	if e := s.enqueueDueSchedules(now); e != nil {
		t.Fatal(e)
	}
	runs, e := s.ScheduleRuns(20)
	if e != nil || len(runs) != 1 || runs[0].ContextFormat != 1 || runs[0].Trigger != "scheduled" {
		t.Fatal(runs, e)
	}
	original, e := readScheduleRunContext(s.DB, runs[0])
	if e != nil || original.NextRunAt != due || original.Script != v.Script || original.Revision != v.Revision {
		t.Fatal("due snapshot not original", original, e)
	}
	current, e := s.Schedule(v.ID)
	if e != nil || current.NextRunAt <= now.Unix() || current.Revision != v.Revision+1 {
		t.Fatal("cursor not advanced exactly once", current, e)
	}
	before := scheduleIntentRows(t, s)
	if e = s.enqueueDueSchedules(now); e != nil || scheduleIntentRows(t, s) != before {
		t.Fatal("same due scan queued again", e)
	}
	// Private SQL simulates a later source change, not an execution of that script.
	if _, e = s.DB.Exec(`UPDATE schedule_scripts SET script='echo later' WHERE schedule_id=?`, v.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now); e != nil {
		t.Fatal(e)
	}
	var script string
	if e := s.DB.QueryRow(`SELECT script FROM schedule_run_scripts WHERE run_id=?`, runs[0].ID).Scan(&script); e != nil {
		t.Fatal(e)
	}
	if script != v.Script {
		t.Fatal("due execution used later script", script)
	}
}
func TestScheduleManualHTTPActualReplyLossUsesOriginalRun(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	v := intentScriptPlan(t, s, now)
	hash, e := bcrypt.GenerateFromPassword([]byte("private-m725-fixture"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); e != nil {
		t.Fatal(e)
	}
	origin := "http://127.0.0.1:19100"
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: origin, Socket: "/missing-m725-executor"})
	if e != nil {
		t.Fatal(e)
	}
	var lost atomic.Bool
	var posts atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saved := httptest.NewRecorder()
		a.ServeHTTP(saved, r)
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/run") {
			posts.Add(1)
			if saved.Code == 202 && lost.CompareAndSwap(false, true) {
				c, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				_ = c.Close()
				return
			}
		}
		for k, v := range saved.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(saved.Code)
		_, _ = w.Write(saved.Body.Bytes())
	}))
	defer peer.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 4 * time.Second}
	defer client.CloseIdleConnections()
	call := func(method, path, body, key, csrf string, cookie *http.Cookie) (*http.Response, error) {
		r, e := http.NewRequest(method, peer.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return client.Do(r)
	}
	response, e := call("POST", "/api/login", `{"username":"admin","password":"private-m725-fixture"}`, "", "", nil)
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 {
		t.Fatal(response.StatusCode)
	}
	cookie := response.Cookies()[0]
	var session accountSession
	if e = json.NewDecoder(response.Body).Decode(&session); e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	path := "/api/schedules/" + v.ID + "/run"
	key := ID()
	body := `{"expected_revision":1}`
	if response, e = call("POST", path, body, key, session.CSRF, cookie); e == nil {
		response.Body.Close()
		t.Fatal("actual committed reply was not lost")
	}
	runs, e := s.ScheduleRuns(10)
	if e != nil || len(runs) != 1 || !lost.Load() {
		t.Fatal("original first request not committed", runs, e)
	}
	original := runs[0]
	if _, e = s.DB.Exec(`UPDATE schedule_runs SET state='failed',error='constructed interrupted result' WHERE id=?`, original.ID); e != nil {
		t.Fatal(e)
	}
	v.Script = "echo later\n"
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	before := scheduleIntentRows(t, s)
	response, e = call("POST", path, body, key, session.CSRF, cookie)
	if e != nil {
		t.Fatal(e)
	}
	var got ScheduleRun
	if e = json.NewDecoder(response.Body).Decode(&got); e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 202 || got.ID != original.ID || got.State != "failed" || posts.Load() != 2 {
		t.Fatal("replay replaced or retried original", got, response.StatusCode, posts.Load())
	}
	if scheduleIntentRows(t, s) != before {
		t.Fatal("original HTTP receipt changed plan/run/history")
	}
	response, e = call("GET", "/api/schedules/runs/detail/"+original.ID, "", "", "", cookie)
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 {
		t.Fatal(response.StatusCode)
	}
	response.Body.Close()
	for _, tc := range []struct {
		name, csrf string
		cookie     *http.Cookie
		status     int
	}{{"no session", "", nil, 401}, {"wrong csrf", "wrong", cookie, 403}} {
		response, e = call("POST", path, body, ID(), tc.csrf, tc.cookie)
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		if response.StatusCode != tc.status {
			t.Fatal(tc.name, response.StatusCode)
		}
	}
	response, e = call("POST", path, body, ID(), session.CSRF, cookie)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 409 {
		t.Fatal("fresh stale revision accepted", response.StatusCode)
	}
	response, e = call("POST", path, `{}`, ID(), session.CSRF, cookie)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 409 {
		t.Fatal("key without confirmed revision accepted")
	}
	if scheduleIntentRows(t, s) != before {
		t.Fatal("denied requests mutated business records")
	}
}

func intentSite(t *testing.T, s *Store, name, slug string) string {
	t.Helper()
	j, e := s.CreateSite(name, slug, ID(), "admin")
	if e != nil {
		t.Fatal(e)
	}
	var id string
	if e = s.DB.QueryRow(`SELECT site_id FROM jobs WHERE id=?`, j).Scan(&id); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`UPDATE sites SET status='running' WHERE id=?`, id); e != nil {
		t.Fatal(e)
	}
	return id
}
func TestScheduleStartedContextKeepsKindAndRemote(t *testing.T) {
	s := testStore(t)
	s.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	now := time.Now()
	remote := func(name string) BackupRemote {
		v, e := s.SaveBackupRemote("", BackupRemoteInput{Name: name, BaseURL: "https://dav.example.test/" + name, Username: "fixture", Password: "private-fixture", PathPrefix: "owned", Enabled: true}, "admin")
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	ra, rb := remote("original"), remote("later")
	site := intentSite(t, s, "original backup", "original-backup")
	v, e := s.CreateSchedule(Schedule{Name: "original remote", Kind: "site_backup", TargetID: site, RemoteID: ra.ID, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 3, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now); e != nil {
		t.Fatal(e)
	}
	v.RemoteID = rb.ID
	if v, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	// The same plan can now be edited to another kind without redirecting the
	// already-started backup to a different worker or changing its remote.
	v.Kind = "log_cleanup"
	v.RemoteID = ""
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	current, e := s.ScheduleRun(run.ID)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/sites/"+site+"/backups" {
			t.Fatal(r.URL.Path)
		}
		raw, _ := json.Marshal(SiteBackup{ID: current.ArtifactID, SiteID: site, Format: "zip", Files: 1, Bytes: 20, SHA256: Hash("original"), CreatedAt: Now()})
		return &http.Response{StatusCode: 201, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	if e = s.executeSiteScheduleRun(context.Background(), ex, now); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	if copy, e := s.RemoteCopy(ra.ID, "site", current.ArtifactID); e != nil || copy.State != "pending" {
		t.Fatal("original remote was lost", copy, e)
	}
	if _, e := s.RemoteCopy(rb.ID, "site", current.ArtifactID); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("later remote was not exactly absent", e)
	}
}
func TestScheduleQueuedMySQLKeepsOriginalDatabase(t *testing.T) {
	s := testStore(t)
	server, db := scheduleDatabaseFixture(t, s)
	now := time.Now()
	second := Database{ID: ID(), ServerID: server.ID, Name: "second_data", Username: "db_second", Status: "ready", CreatedAt: Now()}
	if _, e := s.DB.Exec(`INSERT INTO mysql_databases VALUES(?,?,?,?,?,?)`, second.ID, second.ServerID, second.Name, second.Username, second.Status, second.CreatedAt); e != nil {
		t.Fatal(e)
	}
	v, e := s.CreateSchedule(Schedule{Name: "mysql original", Kind: "database_backup", TargetID: db.ID, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 3, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	v.TargetID = second.ID
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now); e != nil {
		t.Fatal(e)
	}
	got, e := s.ScheduleRun(run.ID)
	if e != nil {
		t.Fatal(e)
	}
	var raw string
	if e = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, got.JobID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var op DatabaseOperation
	if e = json.Unmarshal([]byte(raw), &op); e != nil {
		t.Fatal(e)
	}
	if op.Database.ID != db.ID || op.Server.ID != server.ID || op.Backup.ID != got.ArtifactID {
		t.Fatal("queued MySQL target changed", op.Database.ID, op.Server.ID)
	}
}
func TestScheduleStartedMariaDBKeepsOriginalInstance(t *testing.T) {
	if len(runtimecatalog.MariaDB()) == 0 {
		t.Skip("official MariaDB catalog requires x86_64; actual Linux test must execute this positive")
	}
	s := testStore(t)
	now := time.Now()
	db, instance := mariaBackupTestTargets()
	instance.Name = "maria-original"
	instance.ReleaseID = "mariadb-11.8.9"
	if e := ValidateMariaDBInstance(instance); e != nil {
		t.Fatal(e)
	}
	v, e := s.CreateSchedule(Schedule{Name: "maria original", Kind: "database_backup", DatabaseEngine: "mariadb", TargetID: db.ID, TargetName: db.Name, InstanceID: instance.ID, InstanceName: instance.Name, ReleaseID: instance.ReleaseID, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 3, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now); e != nil {
		t.Fatal(e)
	}
	later := v
	later.TargetID = ID()
	later.TargetName = "later_data"
	later.InstanceID = ID()
	later.InstanceName = "later instance"
	if _, e = s.UpdateSchedule(v.ID, later, "admin", now); e != nil {
		t.Fatal(e)
	}
	got, e := s.ScheduleRun(run.ID)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	ex := mariaBackupTestExecutor(t, db, instance, func(id string) (MariaDBBackup, error) {
		calls++
		if id != got.ArtifactID {
			t.Fatal("artifact changed", id)
		}
		return MariaDBBackup{ID: id, DatabaseID: db.ID, InstanceID: instance.ID, DatabaseName: db.Name, Version: strings.TrimPrefix(instance.ReleaseID, "mariadb-"), Bytes: 20, SHA256: Hash("maria original"), CreatedAt: Now()}, nil
	})
	if e = s.executeMariaDBScheduleRun(context.Background(), ex, now); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	got, e = s.ScheduleRun(run.ID)
	if e != nil || got.State != "succeeded" {
		t.Fatal(got, e)
	}
}
func TestScheduleStartedLogCleanupKeepsRetentionAndSite(t *testing.T) {
	s := testStore(t)
	now := time.Now()
	site := intentSite(t, s, "logs original", "logs-original")
	later := intentSite(t, s, "logs later", "logs-later")
	v, e := s.CreateSchedule(Schedule{Name: "log original", Kind: "log_cleanup", TargetID: site, ScheduleType: "daily", Timezone: "UTC", Hour: 3, RetentionCount: 30, Enabled: true}, "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	run, e := s.QueueScheduleRun(v.ID, "manual", "admin", now)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.startQueuedScheduleRun(now); e != nil {
		t.Fatal(e)
	}
	v.TargetID = later
	v.RetentionCount = 1
	if _, e = s.UpdateSchedule(v.ID, v, "admin", now); e != nil {
		t.Fatal(e)
	}
	calls := 0
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var in LogCleanupRequest
		if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
			t.Fatal(e)
		}
		if in.SiteID != site || in.RetentionDays != 30 || r.URL.Path != "/v1/sites/"+site+"/logs/cleanup" {
			t.Fatal("log cleanup scope changed", r.URL.Path, in)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"rotated":1,"deleted":0,"deleted_bytes":0,"files":[]}`))}, nil
	})}}
	if e = s.executeLogCleanupScheduleRun(context.Background(), ex, now); e != nil {
		t.Fatal(e)
	}
	got, e := s.ScheduleRun(run.ID)
	if e != nil || got.State != "succeeded" || calls != 1 {
		t.Fatal(got, calls, e)
	}
}
func TestScheduleContextWriteFailureRollsBackRunAndCursor(t *testing.T) {
	for _, trigger := range []string{"manual", "scheduled"} {
		t.Run(trigger, func(t *testing.T) {
			s := testStore(t)
			now := time.Now()
			v := intentScriptPlan(t, s, now)
			if trigger == "scheduled" {
				if _, e := s.DB.Exec(`UPDATE schedules SET next_run_at=? WHERE id=?`, now.Add(-time.Minute).Unix(), v.ID); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := s.DB.Exec(`CREATE TRIGGER refuse_context BEFORE INSERT ON schedule_run_contexts BEGIN SELECT RAISE(ABORT,'constructed context storage failure');END`); e != nil {
				t.Fatal(e)
			}
			before := scheduleIntentRows(t, s)
			if trigger == "manual" {
				if _, e := s.QueueManualScheduleRun(v.ID, ID(), v.Revision, "admin", now); e == nil {
					t.Fatal("context storage failure accepted")
				}
			} else {
				if e := s.enqueueDueSchedules(now); e != nil {
					t.Fatal(e)
				}
			}
			if scheduleIntentRows(t, s) != before {
				t.Fatal("failed context left a run, audit or advanced cursor")
			}
		})
	}
}
