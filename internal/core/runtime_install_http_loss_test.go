package core

import (
	"encoding/json"
	"fmt"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRuntimeInstallHTTPOriginalRequestAfterLostReply(t *testing.T) {
	for _, bundle := range []bool{false, true} {
		t.Run(fmt.Sprint("bundle=", bundle), func(t *testing.T) {
			s := testStore(t)
			accessUser(t, s, "admin", "admin", nil)
			a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Socket: "/missing"})
			if e != nil {
				t.Fatal(e)
			}
			path := "/api/runtimes/install"
			body := fmt.Sprintf(`{"release_id":%q}`, runtimecatalog.Nginx[0].ID)
			want := 1
			if bundle {
				path += "-bundle"
				body = fmt.Sprintf(`{"release_ids":[%q,%q]}`, runtimecatalog.Nginx[0].ID, runtimecatalog.PHP[0].ID)
				want = 2
			}
			key := "11111111-1111-4111-8111-111111111111"
			posts := 0
			lost := false
			originalReply := ""
			var mu sync.Mutex
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == "POST" && r.URL.Path == path {
					posts++
					if !lost {
						rr := httptest.NewRecorder()
						a.ServeHTTP(rr, r)
						if rr.Code != 202 {
							t.Errorf("initial enqueue: %d %s", rr.Code, rr.Body.String())
						}
						originalReply = rr.Body.String()
						lost = true
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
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
			tr := &http.Transport{DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			call := func(p, b, csrf string, cookie *http.Cookie) (*http.Response, error) {
				r, _ := http.NewRequest("POST", peer.URL+p, strings.NewReader(b))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", peer.URL)
				if csrf != "" {
					r.Header.Set("X-CSRF-Token", csrf)
					r.Header.Set("Idempotency-Key", key)
				}
				if cookie != nil {
					r.AddCookie(cookie)
				}
				return client.Do(r)
			}
			login, err := call("/api/login", `{"username":"admin","password":"access-test-password-long"}`, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			var me struct {
				CSRF string `json:"csrf"`
			}
			if login.StatusCode != 200 || json.NewDecoder(login.Body).Decode(&me) != nil || len(login.Cookies()) != 1 {
				t.Fatal("login")
			}
			cookie := login.Cookies()[0]
			login.Body.Close()
			if reply, err := call(path, body, me.CSRF, cookie); err == nil {
				reply.Body.Close()
				t.Fatal("dropped response incorrectly confirmed")
			}
			rows, err := s.DB.Query(`SELECT id,payload FROM runtime_jobs ORDER BY id`)
			if err != nil {
				t.Fatal(err)
			}
			original := map[string]string{}
			for rows.Next() {
				var id, payload string
				if err = rows.Scan(&id, &payload); err != nil {
					t.Fatal(err)
				}
				original[id] = payload
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
			if len(original) != want {
				t.Fatal("partial registration", len(original))
			}
			retry, err := call(path, body, me.CSRF, cookie)
			if err != nil {
				t.Fatal(err)
			}
			defer retry.Body.Close()
			mu.Lock()
			originalReplyCopy, postsCopy := originalReply, posts
			mu.Unlock()
			var receipt json.RawMessage
			if retry.StatusCode != 202 || json.NewDecoder(retry.Body).Decode(&receipt) != nil {
				t.Fatal("retry response")
			}
			var first, second any
			if json.Unmarshal([]byte(originalReplyCopy), &first) != nil || json.Unmarshal(receipt, &second) != nil {
				t.Fatal("bad receipt")
			}
			f, _ := json.Marshal(first)
			v, _ := json.Marshal(second)
			if string(f) != string(v) {
				t.Fatal("original receipt changed")
			}
			var count int
			if err = s.DB.QueryRow(`SELECT count(*) FROM runtime_jobs`).Scan(&count); err != nil || count != want || postsCopy != 2 {
				t.Fatal("duplicate jobs", count, postsCopy, err)
			}
			for id, payload := range original {
				var now string
				if err = s.DB.QueryRow(`SELECT payload FROM runtime_jobs WHERE id=?`, id).Scan(&now); err != nil || now != payload {
					t.Fatal("native install attempt changed", id, err)
				}
			}
		})
	}
}
