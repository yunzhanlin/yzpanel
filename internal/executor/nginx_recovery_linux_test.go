//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nginxRecoveryFixture(t *testing.T, state string) (*Service, nginxGuard, string) {
	t.Helper()
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		t.Error("protected Nginx recovery executed a command")
		return "", nil
	})
	g := nginxGuard{JobID: core.ID(), OldID: "nginx-system", NewID: "nginx-1.30.4", State: state}
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(g)
	path := filepath.Join(dir, g.JobID+".json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return s, g, path
}

func TestNginxPendingSelectionProtectsNormalWritesButAllowsOwnRecovery(t *testing.T) {
	s, _, path := nginxRecoveryFixture(t, "pending")
	before, _ := os.ReadFile(path)
	if _, err := s.lockWebMutationContext(context.Background(), true); err == nil || !strings.Contains(err.Error(), "尚待恢复") {
		t.Fatal("normal shared write bypassed pending selection", err)
	}
	if _, err := s.lockSiteWebMutation(context.Background()); err == nil || !strings.Contains(err.Error(), "尚待恢复") {
		t.Fatal("website apply bypassed pending selection", err)
	}
	if err := s.applyWAF(context.Background(), nil, true, func(string) {}); err == nil || !strings.Contains(err.Error(), "尚待恢复") {
		t.Fatal("direct WAF helper bypassed pending selection", err)
	}
	if result, err := s.Apply(context.Background(), siteApplyInput()); err == nil || !result.Restored {
		t.Fatal("website was applied before Nginx recovery", result, err)
	}
	unlock, err := s.lockWebMutationAdmission(context.Background(), true, true)
	if err != nil {
		t.Fatal("own Nginx recovery blocked by its selection", err)
	}
	unlock()
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("admission rewrote recovery evidence")
	}
	// A pending website still takes precedence even for Nginx recovery.
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	if _, err := s.enqueueSiteApply(siteApplyInput()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.lockWebMutationAdmission(context.Background(), true, true); err == nil || !strings.Contains(err.Error(), "网站任务") {
		t.Fatal("Nginx recovery bypassed another website's receipt", err)
	}
}

func TestNginxRecoveryRecordsFailClosedWithoutChangingFiles(t *testing.T) {
	for _, kind := range []string{"unknown-state", "bad-id", "bad-version", "other-family", "oversized", "linked-file", "linked-dir", "writable-file"} {
		t.Run(kind, func(t *testing.T) {
			s, g, path := nginxRecoveryFixture(t, "committed")
			switch kind {
			case "unknown-state":
				g.State = "unknown"
			case "bad-id":
				g.JobID = core.ID()
			case "bad-version":
				g.OldID = "../foreign"
			case "other-family":
				g.NewID = "php-8.4.25"
			}
			b, _ := json.Marshal(g)
			if kind == "oversized" {
				b = []byte(strings.Repeat(" ", 4097))
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "linked-file":
				other := filepath.Join(t.TempDir(), "record.json")
				os.WriteFile(other, b, 0600)
				os.Remove(path)
				os.Symlink(other, path)
			case "linked-dir":
				dir := filepath.Dir(path)
				os.Rename(dir, dir+"-real")
				os.Symlink(dir+"-real", dir)
			case "writable-file":
				os.Chmod(path, 0666)
			}
			if err := s.nginxPendingGuard(); err == nil {
				t.Fatal("invalid recovery record admitted a write")
			}
			after, err := os.ReadFile(path)
			if err != nil || string(after) != string(b) {
				t.Fatal("invalid evidence modified", err)
			}
		})
	}
}

func TestNginxTerminalGuardsDoNotBlockNormalWrites(t *testing.T) {
	for _, state := range []string{"committed", "rolled_back", "aborted"} {
		t.Run(state, func(t *testing.T) {
			s, _, _ := nginxRecoveryFixture(t, state)
			unlock, err := s.lockWebMutationContext(context.Background(), true)
			if err != nil {
				t.Fatal(err)
			}
			unlock()
		})
	}
}

func TestNginxSharedProcessLockHelper(t *testing.T) {
	dir := os.Getenv("PANEL_QA_NGINX_LOCK_DIR")
	if dir == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	lock, err := nginxLockContext(ctx, dir)
	if os.Getenv("PANEL_QA_NGINX_LOCK_BUSY") == "1" {
		if !errors.Is(err, context.DeadlineExceeded) {
			if lock != nil {
				lock.Close()
			}
			t.Fatal("separate process bypassed lock", err)
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		lock.Close()
	}
}

func TestNginxSharedFileLockSerializesIndependentProcesses(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := nginxLockContext(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	child := func(busy string) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestNginxSharedProcessLockHelper$")
		cmd.Env = append(os.Environ(), "PANEL_QA_NGINX_LOCK_DIR="+dir, "PANEL_QA_NGINX_LOCK_BUSY="+busy)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("separate-process lock check failed", err, string(out))
		}
	}
	child("1")
	lock.Close()
	child("0")
}

func TestNginxFileLockRejectsLinkedAndWritableObjects(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "hardlink", "writable"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "nginx-switch.lock")
			other := filepath.Join(t.TempDir(), "lock")
			os.WriteFile(other, nil, 0600)
			switch kind {
			case "directory":
				os.Mkdir(path, 0700)
			case "symlink":
				os.Symlink(other, path)
			case "hardlink":
				os.Link(other, path)
			case "writable":
				os.WriteFile(path, nil, 0600)
				os.Chmod(path, 0666)
			}
			if lock, err := nginxLockContext(context.Background(), dir); err == nil {
				lock.Close()
				t.Fatal("unsafe lock object accepted")
			}
		})
	}
}

func TestLifecycleWaitsForProcessLockBeforeTakingServiceMutex(t *testing.T) {
	s := testService(t, nil)
	file, err := nginxLockContext(context.Background(), s.Config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	m := http.NewServeMux()
	s.lifecycleRoutes(m)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		m.ServeHTTP(w, httptest.NewRequest("POST", "/v1/runtimes/lifecycle", bytes.NewBufferString("{}")).WithContext(ctx))
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("lifecycle did not wait for process lock")
	case <-time.After(50 * time.Millisecond):
	}
	if !s.mu.TryLock() {
		cancel()
		t.Fatal("lifecycle took mu before file lock; deadlock with Web writer")
	}
	s.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled lifecycle kept waiting")
	}
	if w.Code != 409 || !strings.Contains(w.Body.String(), "unchanged") {
		t.Fatal(w.Code, w.Body.String())
	}
}
