//go:build linux

package executor

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"
)

func TestTerminalEnvironmentTracksShellDirectoryAndSeparateSessions(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	child := filepath.Join(work, "目录 with space")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	m := &terminalManager{sessions: map[string]*terminalSession{}, account: account.Username, workDir: work, max: 2}
	first, err := m.create(terminalCreateRequest{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.remove(first.id) })
	second, err := m.create(terminalCreateRequest{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.remove(second.id) })
	if v := first.snapshot(0); v.CWD != work || v.User != account.Username || v.Type != "xterm-256color" {
		t.Fatalf("actual initial shell environment: %+v", v)
	}
	if err := first.write([]byte("cd '目录 with space'\r")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for first.snapshot(0).CWD != child {
		if time.Now().After(deadline) {
			t.Fatal("shell directory did not follow cd")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if v := second.snapshot(0); v.CWD != work {
		t.Fatalf("another session inherited cwd: %q", v.CWD)
	}
	if err := first.write([]byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	for {
		first.mu.Lock()
		done := !first.running
		procClosed := first.processDir == nil
		first.mu.Unlock()
		if done {
			if !procClosed || first.snapshot(0).CWD != "" {
				t.Fatal("exited shell retained process directory or stale cwd")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shell did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	second.close()
	if v := second.snapshot(0); v.CWD != "" {
		t.Fatalf("closed session returned cwd: %q", v.CWD)
	}
}

func TestTerminalEnvironmentUnavailableProcDoesNotInventInitialDirectory(t *testing.T) {
	s := &terminalSession{running: true, user: "panel-task"}
	if v := s.snapshot(0); v.CWD != "" {
		t.Fatal("unreadable process cwd replaced with an assumed directory")
	}
}
