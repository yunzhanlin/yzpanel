//go:build linux

package executor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestMySQLRehearsalAdmissionWriterWaitsAcrossProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux admission required")
	}
	if base := os.Getenv("PANEL_REHEARSAL_WAIT_CHILD_ROOT"); base != "" {
		if f, err := lockMySQLRehearsalAdmission(base, true); !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
			if f != nil {
				f.Close()
			}
			t.Fatal("original shared reader was not independently observed", err)
		}
		fmt.Fprintln(os.Stdout, "WAITING_ADMISSION")
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		f, err := waitMySQLRehearsalAdmission(ctx, base)
		if err != nil {
			t.Fatal("normal setup aborted instead of waiting for the original reader", err)
		}
		f.Close()
		return
	}
	parent := privateFixtureDir(t)
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(parent, "registry")
	init, err := lockMySQLRehearsalAdmission(base, true)
	if err != nil {
		t.Fatal(err)
	}
	init.Close()
	reader, err := lockMySQLRehearsalAdmission(base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMySQLRehearsalAdmissionWriterWaitsAcrossProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PANEL_REHEARSAL_WAIT_CHILD_ROOT="+base)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	if line, err := bufio.NewReader(pipe).ReadString('\n'); err != nil || line != "WAITING_ADMISSION\n" {
		t.Fatal("child did not reach the real contended lock", line, err)
	}
	// The other process has already proved it cannot enter. Releasing this exact
	// reader must allow its original setup to continue, without another attempt.
	select {
	case err := <-finished:
		t.Fatal("writer ended while the original reader still owns admission", err)
	case <-time.After(150 * time.Millisecond):
	}
	reader.Close()
	if err = <-finished; err != nil {
		t.Fatal("original waiting writer did not acquire after release", err)
	}
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 1 || entries[0].Name() != "admission.lock" {
		t.Fatal("waiting changed registry effects", entries, err)
	}
}

func TestMySQLRehearsalAdmissionWaitCancellationAndInvalidState(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux admission required")
	}
	t.Run("canceled_before_open_does_not_create_registry", func(t *testing.T) {
		base := filepath.Join(privateFixtureDir(t), "uncreated")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if f, err := waitMySQLRehearsalAdmission(ctx, base); f != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("canceled setup opened admission", f, err)
		}
		if _, err := os.Lstat(base); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("canceled setup created effects", err)
		}
	})
	t.Run("held_writer_honors_deadline_and_reader_still_nonblocking", func(t *testing.T) {
		base := filepath.Join(privateFixtureDir(t), "registry")
		writer, err := lockMySQLRehearsalAdmission(base, true)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		if f, err := waitMySQLRehearsalAdmission(ctx, base); f != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("busy setup ignored the original deadline", f, err)
		}
		if time.Since(started) > 2*time.Second {
			t.Fatal("cancellation waited for the full setup budget")
		}
		if f, err := lockMySQLRehearsalAdmission(base, false); f != nil || !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
			t.Fatal("read-only check changed its busy policy", f, err)
		}
	})
	t.Run("unsafe_leaf_is_not_retried_as_busy", func(t *testing.T) {
		base := filepath.Join(privateFixtureDir(t), "registry")
		if err := os.Mkdir(base, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(base, "admission.lock")
		if err := os.WriteFile(path, []byte("preserve unsafe original"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if f, err := waitMySQLRehearsalAdmission(ctx, base); f != nil || err == nil || errors.Is(err, errMySQLRehearsalAdmissionBusy) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("unsafe state was waited out", f, err)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != "preserve unsafe original" {
			t.Fatal("unsafe original changed", err)
		}
	})
}

func TestMySQLRehearsalCleanupWaitsForAdmission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux cleanup required")
	}
	type input struct {
		Base, Public, Private string
		Request               mysqlRehearsalRequest
	}
	if path := os.Getenv("PANEL_REHEARSAL_CLEANUP_WAIT_INPUT"); path != "" {
		raw, err := os.ReadFile(path)
		var in input
		if err != nil || json.Unmarshal(raw, &in) != nil {
			t.Fatal("private cleanup fixture input unavailable", err)
		}
		if f, err := lockMySQLRehearsalAdmission(in.Base, true); !errors.Is(err, errMySQLRehearsalAdmissionBusy) {
			if f != nil {
				f.Close()
			}
			t.Fatal("original shared reader was not independently observed", err)
		}
		fmt.Fprintln(os.Stdout, "WAITING_CLEANUP")
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		fs := mysqlRehearsalCleanupFS{public: in.Public, private: in.Private}
		cleaned, err := cleanupMySQLRehearsalFS(ctx, in.Base, fs, in.Request, nil)
		if err != nil || cleaned.Phase != "completed" {
			t.Fatal("original cleanup failed on transient reader contention", cleaned.Phase, err)
		}
		return
	}
	base, fs, req, plan, dir := rehearsalCleanupFixture(t)
	record, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(base), "cleanup-wait-input.json")
	raw, err := json.Marshal(input{Base: base, Public: fs.public, Private: fs.private, Request: req})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := lockMySQLRehearsalAdmission(base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMySQLRehearsalCleanupWaitsForAdmission$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PANEL_REHEARSAL_CLEANUP_WAIT_INPUT="+path)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	if line, err := bufio.NewReader(pipe).ReadString('\n'); err != nil || line != "WAITING_CLEANUP\n" {
		t.Fatal("child did not reach contended cleanup admission", line, err)
	}
	select {
	case err := <-finished:
		t.Fatal("cleanup ended while its original reader owns admission", err)
	case <-time.After(150 * time.Millisecond):
	}
	if _, err = os.Stat(filepath.Join(fs.private, plan.Name, "data/b.txt")); err != nil {
		t.Fatal("cleanup touched state before acquiring admission", err)
	}
	reader.Close()
	if err = <-finished; err != nil {
		t.Fatal("original cleanup did not continue after reader release", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil || string(after) != string(record) {
		t.Fatal("original stop record changed", err)
	}
	for _, path := range []string{filepath.Join(fs.private, plan.Name), filepath.Join(fs.public, plan.Name), filepath.Join(dir, "root.cnf")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("original cleanup did not remove bound effects", path, err)
		}
	}
}

func TestMySQLRehearsalCleanupAdmissionCancellationPreservesState(t *testing.T) {
	base, fs, req, plan, dir := rehearsalCleanupFixture(t)
	record, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := lockMySQLRehearsalAdmission(base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err = cleanupMySQLRehearsalFS(ctx, base, fs, req, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("canceled cleanup ignored its original deadline", err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil || string(after) != string(record) {
		t.Fatal("canceled cleanup changed original record", err)
	}
	for _, path := range []string{filepath.Join(fs.private, plan.Name, "data/b.txt"), filepath.Join(fs.public, plan.Name), filepath.Join(dir, "root.cnf")} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("canceled cleanup removed bound effects", path, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "cleanup.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("canceled admission published a cleanup intent", err)
	}
}
