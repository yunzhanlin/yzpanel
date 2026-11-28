//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"local/panel/internal/core"
)

// The actual Core and Root handlers communicate over a real private Unix HTTP
// socket. No KDF, installed service or successful archive is fabricated here:
// this qualifies only the low-memory rejection and same-operation journey.
func TestRecoverySetActualLowMemoryCoreUnixHTTPKeepsOriginalReservation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private Core/Root resource rejection")
	}
	available, err := runtimeBuildMemory(os.ReadFile)
	if err != nil || available >= recoverySetKDFMemoryMinimum {
		t.Skip("requires actual constrained cgroup")
	}
	root := t.TempDir()
	if err = os.MkdirAll(filepath.Join(root, "var/backups/panel"), 0700); err != nil {
		t.Fatal(err)
	}
	executor := New(Config{SystemRoot: root})
	mux := http.NewServeMux()
	executor.recoveryExportRoutes(mux)
	var posts, gets atomic.Int32
	socket := "@panel-recovery-memory-" + core.ID()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts.Add(1)
		} else if r.Method == "GET" {
			gets.Add(1)
		}
		mux.ServeHTTP(w, r)
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; err != nil && err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	store, err := core.OpenStore(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte("private-admin-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	uid := core.ID()
	if _, err = store.DB.Exec("INSERT INTO users VALUES(?,?,?,?)", uid, "admin", hash, core.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = store.DB.Exec("INSERT INTO app_user_roles VALUES(?,'admin','[]')", uid); err != nil {
		t.Fatal(err)
	}
	app, err := core.NewServer(store, core.Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Executor.Client.CloseIdleConnections()
	backup := core.SystemBackup{ID: core.ID(), Format: "panel-backup-v2", Bytes: 100, SHA256: core.Hash("not opened before admission"), Files: 2, Schema: 54, Arch: "amd64", CreatedAt: core.Now()}
	if err = store.RecordSystemBackup(backup, "admin"); err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	csrf := ""
	request := func(method, path, body, key string, withCSRF bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Origin", app.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if withCSRF {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	login := request("POST", "/api/login", `{"username":"admin","password":"private-admin-password-long"}`, "", false)
	var session struct {
		CSRF string `json:"csrf"`
	}
	if login.Code != 200 || json.Unmarshal(login.Body.Bytes(), &session) != nil || session.CSRF == "" || len(login.Result().Cookies()) == 0 {
		t.Fatal("normal private login", login.Code, login.Body.String())
	}
	cookie, csrf = login.Result().Cookies()[0], session.CSRF
	body := `{"snapshot_id":"` + backup.ID + `","native_waf":false,"passphrase":"private-export-password"}`
	base, key := "/api/backups/recovery-exports", "same-core-root-memory-operation"
	if w := request("POST", base, body, key, false); w.Code != 403 || posts.Load() != 0 {
		t.Fatal("CSRF bypass reached Root", w.Code, posts.Load())
	}
	w := request("POST", base, body, key, true)
	var original core.RecoveryExport
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &original) != nil || original.State != "reserved" || original.Phase != "waiting_memory" || !strings.Contains(original.Error, "384 MiB") || posts.Load() != 1 {
		t.Fatal("actual Root resource rejection lost in Core", w.Code, w.Body.String(), posts.Load())
	}
	if strings.Contains(w.Body.String(), "private-export-password") {
		t.Fatal("password leaked")
	}
	for _, path := range []string{base + "/" + original.ID, base} {
		w = request("GET", path, "", "", false)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "waiting_memory") || posts.Load() != 1 {
			t.Fatal("GET replaced explicit rejection or replayed POST", w.Code, w.Body.String(), posts.Load())
		}
	}
	if w = request("POST", base+"/"+original.ID+"/resume", `{"passphrase":"wrong-original-password"}`, "", true); w.Code != 409 || posts.Load() != 1 {
		t.Fatal("wrong password reached Root", w.Code, posts.Load())
	}
	for _, target := range []string{base, base + "/" + original.ID + "/resume"} {
		payload := body
		if target != base {
			payload = `{"passphrase":"private-export-password"}`
		}
		w = request("POST", target, payload, key, true)
		var again core.RecoveryExport
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &again) != nil || again.ID != original.ID || again.Backup != original.Backup || again.State != "reserved" || again.Phase != "waiting_memory" {
			t.Fatal("same original admission retry drifted", w.Code, w.Body.String())
		}
	}
	if posts.Load() != 3 {
		t.Fatal("implicit resubmission", posts.Load())
	}
	var count int
	if err = store.DB.QueryRow("SELECT count(*) FROM recovery_exports").Scan(&count); err != nil || count != 1 {
		t.Fatal("reservation duplicated", count, err)
	}
	work := filepath.Join(executor.recoveryExportBasePath(), original.ID)
	if _, err = os.Lstat(filepath.Join(work, "journal.json")); !os.IsNotExist(err) {
		t.Fatal("Root dispatched or fabricated journal", err)
	}
	entries, err := os.ReadDir(work)
	if err != nil || len(entries) != 1 || entries[0].Name() != "lock" {
		t.Fatal("Root created product", entries, err)
	}
	var snapshot, mac string
	if err = store.DB.QueryRow("SELECT snapshot_json,request_hmac FROM recovery_exports WHERE id=?", original.ID).Scan(&snapshot, &mac); err != nil || strings.Contains(snapshot, "private-export-password") || len(mac) != 64 {
		t.Fatal("reservation password retention", err)
	}
	// Background reconciliation must only GET the original ID.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	beforeGets := gets.Load()
	workerDone := make(chan struct{})
	go func() { core.RunRecoveryExportWorker(ctx, store, app.Executor); close(workerDone) }()
	deadline := time.Now().Add(8 * time.Second)
	for gets.Load() == beforeGets && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-workerDone
	if gets.Load() == beforeGets || posts.Load() != 3 {
		t.Fatal("background worker did not only observe original ID", gets.Load(), posts.Load())
	}
}
