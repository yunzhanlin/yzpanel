package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Manual browser acceptance uses the real compiled App and real Core queue,
// with no worker. The only executor peer is a private read-only HTTP fixture.
// No interactive control or fault option is compiled into a production binary.
func TestRuntimeInstallFullAppBrowserQA(t *testing.T) {
	if os.Getenv("PANEL_M693_BROWSER_QA") != "1" {
		t.Skip("explicit bounded local browser QA only")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(root, ".local", "m693-full-app")
	bodyLoss := os.Getenv("PANEL_M693_BROWSER_QA_ATTEMPT") == "body-loss-v2"
	if attempt := os.Getenv("PANEL_M693_BROWSER_QA_ATTEMPT"); attempt != "" && !bodyLoss {
		t.Fatal("unknown private browser attempt")
	}
	if bodyLoss {
		q = filepath.Join(q, "body-loss-v2")
	}
	web := filepath.Join(root, "web", "dist")
	if st, err := os.Lstat(q); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 {
		t.Fatal("private QA directory required")
	}
	for _, name := range []string{"ready.json", "stop", "result.json"} {
		if _, e := os.Lstat(filepath.Join(q, name)); !os.IsNotExist(e) {
			t.Fatal("original browser run already exists; inspect it", name, e)
		}
	}
	if _, err = os.Stat(filepath.Join(web, "index.html")); err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) {
		raw, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(q, name), append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s := testStore(t)
	accessUser(t, s, "admin", "admin", nil)
	var mu sync.Mutex
	events := []map[string]any{}
	nativeWrites := []string{}
	original := map[string]string{}
	dropped := map[string]bool{}
	readRows := func() map[string]string {
		rows, e := s.DB.Query(`SELECT id,payload FROM runtime_jobs ORDER BY id`)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var id, payload string
			if e = rows.Scan(&id, &payload); e != nil {
				t.Fatal(e)
			}
			out[id] = payload
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			mu.Lock()
			nativeWrites = append(nativeWrites, r.Method+" "+r.URL.Path)
			mu.Unlock()
			http.Error(w, "read-only fixture", 405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/runtimes":
			io.WriteString(w, `{"installed":[],"retired":[]}`)
		case "/v1/software":
			io.WriteString(w, `[]`)
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		default:
			http.Error(w, `{"error":"outside read-only browser fixture"}`, 503)
		}
	}))
	defer native.Close()
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "private catalog intentionally unavailable", 503)
	}))
	defer repo.Close()
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: web, Socket: "/missing-private-m693-executor"})
	if err != nil {
		t.Fatal(err)
	}
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: native.URL}, Timeout: 2 * time.Second}}
	a.AppCatalog.BaseURL = repo.URL
	a.AppCatalog.HTTP = repo.Client()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queue := r.Method == "POST" && (r.URL.Path == "/api/runtimes/install" || r.URL.Path == "/api/runtimes/install-bundle")
		if queue {
			mu.Lock()
			defer mu.Unlock()
			raw, e := io.ReadAll(io.LimitReader(r.Body, 8192))
			if e != nil {
				http.Error(w, "read", 400)
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			rr := httptest.NewRecorder()
			a.ServeHTTP(rr, r)
			events = append(events, map[string]any{"path": r.URL.Path, "key": r.Header.Get("Idempotency-Key"), "body": string(raw), "status": rr.Code, "reply": rr.Body.String()})
			if rr.Code == 202 && !dropped[r.URL.Path] {
				dropped[r.URL.Path] = true
				for id, payload := range readRows() {
					if _, ok := original[id]; !ok {
						original[id] = payload
					}
				}
				write("queue-observed.json", map[string]any{"events": events, "original": original})
				conn, buffer, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				if bodyLoss {
					// Deliver headers and one body byte, then really break TCP.
					// A browser must not treat a retried empty connection as
					// proof that an unknown JSON receipt reached the App.
					fmt.Fprintf(buffer, "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n{", rr.Body.Len()+64)
					buffer.Flush()
				}
				conn.Close()
				return
			}
			for k, vs := range rr.Header() {
				w.Header()[k] = vs
			}
			w.WriteHeader(rr.Code)
			w.Write(rr.Body.Bytes())
			write("queue-observed.json", map[string]any{"events": events, "original": original})
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" && r.URL.Path != "/api/session/activity" {
			http.Error(w, "private browser QA write not permitted", 405)
			return
		}
		a.ServeHTTP(w, r)
	}))
	defer peer.Close()
	a.Config.Origin = peer.URL
	write("ready.json", map[string]any{"url": peer.URL, "pid": os.Getpid(), "web_dir": web, "scope": "real compiled App + real Core auth/queue/SQLite; read-only executor fixture; no workers or installs", "deadline_seconds": 900, "body_loss_after_headers": bodyLoss, "started_utc": time.Now().UTC().Format(time.RFC3339Nano)})
	fmt.Println("M693 private full App ready", peer.URL)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(15 * time.Minute)
	defer deadline.Stop()
	completed := false
wait:
	for {
		select {
		case <-ticker.C:
			if b, e := os.ReadFile(filepath.Join(q, "stop")); e == nil {
				completed = strings.TrimSpace(string(b)) == "complete"
				break wait
			}
		case <-deadline.C:
			break wait
		}
	}
	mu.Lock()
	final := readRows()
	held := len(original) == 4 && len(final) == 4
	for id, payload := range original {
		if final[id] != payload {
			held = false
		}
	}
	counts := map[string]int{}
	keys := map[string]string{}
	same := true
	for _, e := range events {
		path := e["path"].(string)
		counts[path]++
		key := e["key"].(string)
		if old, ok := keys[path]; ok && old != key {
			same = false
		}
		keys[path] = key
	}
	result := map[string]any{"completed_by_browser": completed, "events": events, "original": original, "final": final, "payloads_held": held, "same_keys": same, "counts": counts, "executor_writes": nativeWrites, "worker_started": false, "runtime_installed": false, "scope": "host full App/Core queue, not Debian12 native or installed panel", "body_loss_after_headers": bodyLoss}
	write("result.json", result)
	mu.Unlock()
	if !completed || !held || !same || counts["/api/runtimes/install"] != 2 || counts["/api/runtimes/install-bundle"] != 2 || len(nativeWrites) != 0 {
		t.Fatal("full App original-request acceptance not complete; inspect result")
	}
}
