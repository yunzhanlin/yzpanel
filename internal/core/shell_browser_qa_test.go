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

// Read-only, opt-in browser QA of the compiled shell and mixed task states.
// Rows are explicit fixtures, not jobs claimed or executed by a worker.
func TestCompiledShellReadOnlyBrowserQA(t *testing.T) {
	if os.Getenv("PANEL_M694_BROWSER_QA") != "1" {
		t.Skip("explicit bounded local read-only browser QA only")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(root, ".local", "m694-shell-readonly")
	if attempt := os.Getenv("PANEL_M694_BROWSER_ATTEMPT"); attempt != "" {
		if attempt != "final-v2" && attempt != "final-v3" {
			t.Fatal("unknown private read-only browser attempt")
		}
		q = filepath.Join(q, attempt)
	}
	st, err := os.Lstat(q)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 {
		t.Fatal("private QA directory required")
	}
	for _, name := range []string{"ready.json", "stop", "result.json"} {
		if _, e := os.Lstat(filepath.Join(q, name)); !os.IsNotExist(e) {
			t.Fatal("original browser run exists; inspect, do not replay", name, e)
		}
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
	states := []string{"queued", "queued", "queued", "queued", "running", "succeeded", "failed", "needs_attention"}
	for i, state := range states {
		_, err = s.DB.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,idempotency_key,created_at,updated_at) VALUES(?,?,'install_runtime',?,?,?,?)`, fmt.Sprintf("%032x", i+1), fmt.Sprintf("shell-fixture-%d", i+1), state, ID(), Now(), Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	readRows := func() []string {
		rows, e := s.DB.Query(`SELECT id||'|'||target_id||'|'||state||'|'||payload||'|'||created_at||'|'||updated_at FROM runtime_jobs ORDER BY id`)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		out := []string{}
		for rows.Next() {
			var row string
			if e = rows.Scan(&row); e != nil {
				t.Fatal(e)
			}
			out = append(out, row)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	original := readRows()
	var mu sync.Mutex
	rejectedWrites := []string{}
	nativeWrites := []string{}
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
			http.Error(w, `{"error":"outside private read-only shell fixture"}`, 503)
		}
	}))
	defer native.Close()
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "private catalog unavailable", 503)
	}))
	defer repo.Close()
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: filepath.Join(root, "web", "dist"), Socket: "/missing-private-m694-executor"})
	if err != nil {
		t.Fatal(err)
	}
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: native.URL}, Timeout: 2 * time.Second}}
	a.AppCatalog.BaseURL, a.AppCatalog.HTTP = repo.URL, repo.Client()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" && r.URL.Path != "/api/session/activity" {
			mu.Lock()
			rejectedWrites = append(rejectedWrites, r.Method+" "+r.URL.Path)
			mu.Unlock()
			http.Error(w, "private shell QA does not permit product writes", 405)
			return
		}
		a.ServeHTTP(w, r)
	}))
	defer peer.Close()
	a.Config.Origin = peer.URL
	write("ready.json", map[string]any{"url": peer.URL, "pid": os.Getpid(), "states": states, "original_rows": original, "started_utc": time.Now().UTC().Format(time.RFC3339Nano), "deadline_seconds": 1200, "scope": "compiled App/real Core auth/read APIs; mixed SQLite rows and executor are fixtures; no worker/queue/install/VM"})
	fmt.Println("M694 private read-only shell ready", peer.URL)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(20 * time.Minute)
	defer deadline.Stop()
	complete := false
wait:
	for {
		select {
		case <-ticker.C:
			if b, e := os.ReadFile(filepath.Join(q, "stop")); e == nil {
				complete = strings.TrimSpace(string(b)) == "complete"
				break wait
			}
		case <-deadline.C:
			break wait
		}
	}
	final := readRows()
	held := strings.Join(original, "\n") == strings.Join(final, "\n")
	mu.Lock()
	defer mu.Unlock()
	write("result.json", map[string]any{"completed_by_browser": complete, "original_rows": original, "final_rows": final, "rows_held": held, "rejected_product_writes": rejectedWrites, "executor_writes": nativeWrites, "worker_started": false, "runtime_installed": false})
	if !complete || !held || len(rejectedWrites) != 0 || len(nativeWrites) != 0 {
		t.Fatal("read-only shell browser acceptance incomplete; inspect original result")
	}
}
