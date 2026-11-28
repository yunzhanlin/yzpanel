package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Real Core auth/CSRF/HTTP/SQLite queue, with no executor or SQL worker. The
// first accepted response is dropped at the TCP connection, not rewritten to
// a successful result. An explicit retry must retain the original archive.
func TestDatabaseBackupHTTPOriginalKeyAfterLostReceipt(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "admin", "admin", nil)
	_, db := scheduleDatabaseFixture(t, s)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	key := "11111111-1111-4111-8111-111111111111"
	lost, backupRequests := false, 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/databases/items/"+db.ID+"/backup" {
			backupRequests++
			if r.Header.Get("Idempotency-Key") == key && !lost && r.Header.Get("X-CSRF-Token") != "" {
				reply := httptest.NewRecorder()
				a.ServeHTTP(reply, r)
				if reply.Code != 202 {
					t.Errorf("initial request not accepted: %d %s", reply.Code, reply.Body.String())
				}
				lost = true
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
				return
			}
		}
		a.ServeHTTP(w, r)
	}))
	defer peer.Close()
	a.Config.Origin = peer.URL
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request := func(path, body, csrf, requestKey string, cookie *http.Cookie) (*http.Response, error) {
		r, e := http.NewRequest(http.MethodPost, peer.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", peer.URL)
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return client.Do(r)
	}
	login, err := request("/api/login", `{"username":"admin","password":"access-test-password-long"}`, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var identity struct {
		CSRF string `json:"csrf"`
	}
	if login.StatusCode != 200 || json.NewDecoder(login.Body).Decode(&identity) != nil || len(login.Cookies()) != 1 {
		t.Fatal("login failed")
	}
	cookie := login.Cookies()[0]
	login.Body.Close()
	path := "/api/databases/items/" + db.ID + "/backup"
	if denied, e := request(path, `{}`, "", "no-csrf", cookie); e != nil {
		t.Fatal(e)
	} else {
		denied.Body.Close()
		if denied.StatusCode != 403 {
			t.Fatal("CSRF bypass", denied.StatusCode)
		}
	}
	if reply, e := request(path, `{}`, identity.CSRF, key, cookie); e == nil {
		reply.Body.Close()
		t.Fatal("dropped TCP response incorrectly reported as confirmed")
	}
	var originalID, originalPayload string
	if err = s.DB.QueryRow(`SELECT id,payload FROM mysql_jobs WHERE idempotency_key=?`, key).Scan(&originalID, &originalPayload); err != nil {
		t.Fatal(err)
	}
	replay, err := request(path, `{}`, identity.CSRF, key, cookie)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		JobID string `json:"job_id"`
	}
	if replay.StatusCode != 202 || json.NewDecoder(replay.Body).Decode(&receipt) != nil || receipt.JobID != originalID {
		t.Fatal("explicit same-key retry did not resolve the original task")
	}
	replay.Body.Close()
	var count int
	var payload string
	if err = s.DB.QueryRow(`SELECT count(*) FROM mysql_jobs WHERE kind='backup_database'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate queued work", count, err)
	}
	if err = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, originalID).Scan(&payload); err != nil || payload != originalPayload {
		t.Fatal("original archive or request changed", err)
	}
	if backupRequests != 3 || !lost {
		t.Fatal("unexpected HTTP dispatch count", backupRequests, lost)
	}
}
