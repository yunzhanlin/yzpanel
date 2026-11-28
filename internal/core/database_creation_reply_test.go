package core

import (
	"encoding/json"
	"io"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Uses real SQLite and HTTP/TCP with the same queue handler as the normal
// routes. Identity and native MySQL completion are constructed, not a live
// authenticated panel or mysqld installation.
func TestDatabaseCreationAfterLostHTTPReply(t *testing.T) {
	for _, releaseID := range []string{"mysql-8.0.46", "mysql-8.4.11"} {
		for _, kind := range []string{"instance", "database"} {
			t.Run(releaseID+"/"+kind, func(t *testing.T) {
				s := testStore(t)
				release, ok := runtimecatalog.Find(releaseID)
				if !ok {
					t.Fatal("missing fixture release")
				}
				if e := s.RecordInstallation(release, "amd64"); e != nil {
					t.Fatal(e)
				}
				request := DatabaseOperation{Action: "create_instance", Server: DatabaseServer{Name: "原业务实例", ReleaseID: releaseID, Port: 13308}}
				if kind == "database" {
					id, e := s.QueueDatabase(request, ID(), "admin")
					if e != nil {
						t.Fatal(e)
					}
					var raw string
					if e = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, id).Scan(&raw); e != nil {
						t.Fatal(e)
					}
					var instance DatabaseOperation
					if e = json.Unmarshal([]byte(raw), &instance); e != nil {
						t.Fatal(e)
					}
					if e = s.FinishDatabase(instance, DatabaseResult{State: "succeeded", ServerStatus: "running"}); e != nil {
						t.Fatal(e)
					}
					server, e := s.DatabaseServer(instance.Server.ID)
					if e != nil {
						t.Fatal(e)
					}
					request = DatabaseOperation{Action: "create_database", Server: server, Database: Database{Name: "original_data"}}
				}
				a := &Server{Store: s}
				var count atomic.Int32
				lost := make(chan struct{})
				peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					call := count.Add(1)
					var op DatabaseOperation
					if e := json.NewDecoder(r.Body).Decode(&op); e != nil {
						t.Error(e)
						w.WriteHeader(400)
						return
					}
					saved := httptest.NewRecorder()
					a.queueDatabase(saved, r, identity{Username: "admin"}, op)
					if call == 1 {
						defer close(lost)
						if saved.Code != 202 {
							t.Error(saved.Code, saved.Body.String())
							w.WriteHeader(500)
							return
						}
						conn, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						_ = conn.Close()
						return
					}
					for k, values := range saved.Header() {
						w.Header()[k] = values
					}
					w.WriteHeader(saved.Code)
					_, _ = w.Write(saved.Body.Bytes())
				}))
				defer peer.Close()
				key := ID()
				call := func(op DatabaseOperation) (*http.Response, error) {
					body, e := json.Marshal(op)
					if e != nil {
						t.Fatal(e)
					}
					r, e := http.NewRequest("POST", peer.URL+"/queue", strings.NewReader(string(body)))
					if e != nil {
						t.Fatal(e)
					}
					r.Header.Set("Idempotency-Key", key)
					return peer.Client().Do(r)
				}
				response, e := call(request)
				if e == nil {
					response.Body.Close()
					t.Fatal("first response not lost")
				}
				<-lost
				if count.Load() != 1 {
					t.Fatal("automatic POST replay", count.Load())
				}
				var original string
				if e = s.DB.QueryRow(`SELECT id FROM mysql_jobs WHERE idempotency_key=?`, key).Scan(&original); e != nil {
					t.Fatal(e)
				}
				before := databaseCreationSnapshot(t, s)
				response, e = call(request)
				if e != nil {
					t.Fatal(e)
				}
				raw, e := io.ReadAll(response.Body)
				response.Body.Close()
				if e != nil || response.StatusCode != 202 {
					t.Fatal(response.StatusCode, string(raw), e)
				}
				var receipt map[string]string
				if e = json.Unmarshal(raw, &receipt); e != nil || receipt["job_id"] != original {
					t.Fatal("original receipt lost", receipt, e)
				}
				if count.Load() != 2 || databaseCreationSnapshot(t, s) != before {
					t.Fatal("original continuation changed SQL or made extra requests")
				}
				changed := request
				if kind == "instance" {
					changed.Server.Port++
				} else {
					changed.Database.Name = "different_data"
				}
				response, e = call(changed)
				if e != nil {
					t.Fatal(e)
				}
				response.Body.Close()
				if response.StatusCode != 409 || databaseCreationSnapshot(t, s) != before {
					t.Fatal("changed parameters accepted for original key", response.StatusCode)
				}
				var payload string
				if e = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, original).Scan(&payload); e != nil {
					t.Fatal(e)
				}
				var op DatabaseOperation
				if e = json.Unmarshal([]byte(payload), &op); e != nil {
					t.Fatal(e)
				}
				if e = s.FinishDatabase(op, DatabaseResult{State: "failed", Error: "constructed native operation failure"}); e != nil {
					t.Fatal(e)
				}
				terminal := databaseCreationSnapshot(t, s)
				response, e = call(request)
				if e != nil {
					t.Fatal(e)
				}
				raw, _ = io.ReadAll(response.Body)
				response.Body.Close()
				if response.StatusCode != 202 || json.Unmarshal(raw, &receipt) != nil || receipt["job_id"] != original || databaseCreationSnapshot(t, s) != terminal {
					t.Fatal("original failed task was retried or replaced")
				}
				t.Log("one actual TCP reply lost after queue commit; explicit same key returns original queued or failed task; eight business tables unchanged; no native MySQL execution")
			})
		}
	}
}
func databaseCreationSnapshot(t *testing.T, s *Store) string {
	t.Helper()
	var all []any
	for _, name := range []string{"mysql_jobs", "mysql_servers", "mysql_databases", "mysql_accounts", "mysql_backups", "runtime_installations", "runtime_instances", "audit_logs"} {
		rows, e := s.DB.Query(`SELECT * FROM ` + name + ` ORDER BY rowid`)
		if e != nil {
			t.Fatal(e)
		}
		cols, e := rows.Columns()
		if e != nil {
			t.Fatal(e)
		}
		var records [][]any
		for rows.Next() {
			values := make([]any, len(cols))
			refs := make([]any, len(cols))
			for i := range values {
				refs[i] = &values[i]
			}
			if e = rows.Scan(refs...); e != nil {
				t.Fatal(e)
			}
			records = append(records, values)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
		all = append(all, []any{name, cols, records})
	}
	raw, e := json.Marshal(all)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}
