//go:build linux

package executor

import (
	"context"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func recoveryProgressFixture(t *testing.T) (*Service, recoveryRunControl, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root private recovery progress")
	}
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "var/lib/panel-executor"), 0750); e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: root})
	token := strings.Repeat("c", 64)
	v := recoveryRunControl{Format: "panel-recovery-control-v1", TokenHash: core.Hash(token), SnapshotSHA256: strings.Repeat("d", 64), Status: core.RecoveryRunStatus{ID: core.ID(), State: "running", UpdatedAt: core.Now(), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), EntryPaths: []string{"/12345678ab/"}, Phases: []core.RecoveryRunPhase{{Name: "web", State: "running"}}}}
	if e := s.writeRecoveryControl(v); e != nil {
		t.Fatal(e)
	}
	return s, v, token
}

func TestRecoveryProgressPrivateProjectionAndExpiredToken(t *testing.T) {
	s, v, token := recoveryProgressFixture(t)
	p := filepath.Join(s.systemPath(recoveryControlBase), v.Status.ID+".json")
	raw, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "passphrase") {
		t.Fatal("raw capability or password persisted")
	}
	before, _ := os.Stat(p)
	got, e := s.recoveryProgress(context.Background(), v.Status.ID, token)
	if e != nil || got.ID != v.Status.ID {
		t.Fatal(got, e)
	}
	after, _ := os.Stat(p)
	if !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
		t.Fatal("readonly status rewrote receipt")
	}
	if _, e = s.recoveryProgress(context.Background(), v.Status.ID, strings.Repeat("b", 64)); e == nil {
		t.Fatal("wrong token accepted")
	}
	v.Status.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	if e = s.writeRecoveryControl(v); e != nil {
		t.Fatal(e)
	}
	if _, e = s.recoveryProgress(context.Background(), v.Status.ID, token); e == nil {
		t.Fatal("expired capability accepted")
	}
	if e = os.Link(p, filepath.Join(t.TempDir(), "linked")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.readRecoveryControl(v.Status.ID); e == nil {
		t.Fatal("linked control accepted")
	}
}

func TestRecoveryProgressSameLoopbackPortHandoff(t *testing.T) {
	s, v, token := recoveryProgressFixture(t)
	read := s.recoveryProgress
	handler := core.RecoveryProgressHandler(read)
	first, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := first.Addr().String()
	front := &http.Server{Handler: handler}
	go front.Serve(first)
	client := &http.Client{Timeout: 3 * time.Second}
	path := "/api/recovery-progress/" + v.Status.ID + "/" + token
	check := func(want string) {
		t.Helper()
		r, e := client.Get("http://" + address + path)
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || !strings.Contains(string(body), want) {
			t.Fatal(r.StatusCode, string(body))
		}
	}
	check("running")
	client.CloseIdleConnections()
	front.Close()
	replacement, e := s.startRecoveryLoopbackProgressAt(address)
	if e != nil {
		t.Fatal(e)
	}
	check("running")
	r, e := client.Post("http://"+address+path, "application/json", strings.NewReader(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 404 {
		t.Fatal("progress replacement accepted mutation", r.StatusCode)
	}
	r, e = client.Get("http://" + address + "/api/login")
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 404 {
		t.Fatal("replacement offered login route")
	}
	client.CloseIdleConnections()
	replacement.close()
	v.Status.State = "complete"
	v.Status.UpdatedAt = core.Now()
	if e = s.writeRecoveryControl(v); e != nil {
		t.Fatal(e)
	}
	last, e := net.Listen("tcp", address)
	if e != nil {
		t.Fatal(e)
	}
	back := &http.Server{Handler: handler}
	defer back.Close()
	go back.Serve(last)
	check("complete")
	if p, e := s.startRecoveryLoopbackProgressAt("0.0.0.0:0"); e == nil {
		p.close()
		t.Fatal("progress bound public interface")
	}
}
