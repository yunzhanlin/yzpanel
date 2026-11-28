package core

import (
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestArchiveRestoreHTTPRejectsUnsafeInputsAndQueuesOnlyAfterFreshPlan(t *testing.T) {
	s := testStore(t)
	p := archiveReservationFixture(t, s, "")
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer", "operator"} {
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); err != nil {
			t.Fatal(err)
		}
		if role != "admin" {
			if _, err := s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,?,?)`, role, role, `["`+p.Site.ID+`"]`); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	calls, mode := 0, "valid"
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/sites/"+p.Site.ID+"/archive-restore-plan" {
			t.Error("HTTP handler wrote Root or fetched unrelated plan", r.Method, r.URL.Path)
		}
		if mode == "offline" {
			return nil, errors.New("unavailable")
		}
		v := p
		v.Checks = append([]ArchiveRestoreCheck{}, p.Checks...)
		if mode == "unsupported" {
			v.Support = false
		}
		if mode == "changed-source" {
			v.Evidence.SnapshotSHA = Hash("different source")
		}
		if mode == "blocked" {
			v.Checks[0].State = "blocked"
			v.Checks[0].Detail = "foreign original directory"
			v.Evidence.Checked = false
		}
		return archiveWorkerReply(t, 200, v), nil
	})}}
	login := func(role string) (string, *http.Cookie) {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+role+`","password":"test-password-long"}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var auth map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &auth)
		return auth["csrf"], w.Result().Cookies()[0]
	}
	base := "/api/sites/archives/" + p.Site.ID + "/restore"
	body := `{"expected_snapshot_sha256":"` + p.Evidence.SnapshotSHA + `","confirm_domain":"` + p.Site.Domain + `"}`
	request := func(path, raw, token, key string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(raw))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", token)
		r.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request(base, body, "", ID(), nil); w.Code != 401 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	for _, role := range []string{"viewer", "operator"} {
		token, cookie := login(role)
		if w := request(base, body, token, ID(), cookie); w.Code != 403 || calls != 0 {
			t.Fatal(role, w.Code, calls)
		}
	}
	token, cookie := login("admin")
	if w := request(base, body, "", ID(), cookie); w.Code != 403 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	for _, invalid := range []struct{ path, body, key string }{
		{base + "?force=true", body, ID()}, {strings.Replace(base, p.Site.ID, "bad", 1), body, ID()}, {base, body, ""},
		{base, strings.Replace(body, p.Evidence.SnapshotSHA, "123", 1), ID()}, {base, strings.TrimSuffix(body, "}") + `,"force":true}`, ID()}, {base, body + `{}`, ID()},
	} {
		before := reservationFingerprint(t, s)
		if w := request(invalid.path, invalid.body, token, invalid.key, cookie); w.Code != 400 || calls != 0 {
			t.Fatal(w.Code, w.Body.String(), calls)
		}
		if before != reservationFingerprint(t, s) {
			t.Fatal("invalid public request changed resource claims")
		}
	}
	for _, scenario := range []string{"unsupported", "changed-source", "blocked", "offline"} {
		mode = scenario
		before := reservationFingerprint(t, s)
		w := request(base, body, token, ID(), cookie)
		if w.Code != 409 && !(scenario == "offline" && w.Code == 503) {
			t.Fatal(scenario, w.Code, w.Body.String())
		}
		if before != reservationFingerprint(t, s) {
			t.Fatal("untrusted or blocked plan reserved resources")
		}
	}
	mode = "valid"
	key := ID()
	w := request(base, body, token, key, cookie)
	var accepted map[string]string
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &accepted) != nil || !ValidID(accepted["job_id"]) {
		t.Fatal(w.Code, w.Body.String())
	}
	job, err := s.Job(accepted["job_id"])
	if err != nil || job.State != "queued" || job.Kind != "restore_archive" {
		t.Fatal(job, err)
	}
	in, err := s.frozenSiteApply(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertArchiveReservation(t, s, job, in, "restoring")
	mode = "offline"
	count := calls
	before := reservationFingerprint(t, s)
	duplicate := request(base, body, token, key, cookie)
	if duplicate.Code != 202 || duplicate.Body.String() != w.Body.String() || calls != count || before != reservationFingerprint(t, s) {
		t.Fatal("lost response replay depended on consumed Root source", duplicate.Code, duplicate.Body.String(), calls)
	}
	changed := request(base, strings.Replace(body, p.Site.Domain, "foreign.localhost", 1), token, key, cookie)
	if changed.Code != 409 || calls != count || before != reservationFingerprint(t, s) {
		t.Fatal("same key changed confirmation", changed.Code, calls)
	}
	if _, err = s.DB.Exec(`UPDATE site_archives SET original_domain='foreign.localhost' WHERE site_id=?`, job.SiteID); err != nil {
		t.Fatal(err)
	}
	// Exact job replay still works after source lifecycle changes; it cannot
	// construct a new restore intent or mutate the changed archive.
	before = reservationFingerprint(t, s)
	if replay := request(base, body, token, key, cookie); replay.Code != 202 || calls != count || before != reservationFingerprint(t, s) {
		t.Fatal("committed replay reran preflight", replay.Code, calls)
	}
}

func TestArchiveRestoreInventoryKeepsReservedArchivesWithoutFalseMissingSource(t *testing.T) {
	for _, state := range []string{"restoring", "needs_attention"} {
		t.Run(state, func(t *testing.T) {
			s := testStore(t)
			p := archiveReservationFixture(t, s, "")
			j, in := reserveArchive(t, s, p)
			if state == "needs_attention" {
				if err := s.Finish(j, state, "unproven", nil); err != nil {
					t.Fatal(err)
				}
			}
			out, err := s.SiteArchiveInventory(1, 20, "")
			if err != nil || out.Total != 1 || len(out.Items) != 1 {
				t.Fatal(out, err)
			}
			item := out.Items[0]
			if item.ID != j.SiteID || item.State != state || item.Integrity != state || item.RestoreJobID != j.ID || item.Evidence != nil || item.RestoreSupported {
				t.Fatal(item)
			}
			if err = joinArchiveEvidence(&out, nil); err != nil || out.Items[0].Integrity != state {
				t.Fatal("pending source labeled missing", out, err)
			}
			if _, err = s.Site(j.SiteID); err == nil {
				t.Fatal("pending archive became editable site")
			}
			if out.Items[0].Domain != in.Site.Domain || out.Items[0].Slug != in.Site.Slug {
				t.Fatal("original archive identity hidden", out.Items[0])
			}
		})
	}
}
