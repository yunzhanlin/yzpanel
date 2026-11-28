//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Package-only scheduling of a cooperative read checkpoint. The HTTP test
// cancels the REAL request by closing its TCP connection, not this adapter.
type intrusionReceiptCheckpointContext struct {
	context.Context
	calls      atomic.Int32
	at         int32
	checkpoint func()
}

func (c *intrusionReceiptCheckpointContext) Err() error {
	if c.calls.Add(1) == c.at {
		c.checkpoint()
	}
	return c.Context.Err()
}

func intrusionReceiptCancellationFiles(t *testing.T) (*Service, map[string]string) {
	t.Helper()
	s, lock, _ := intrusionBackendGuardFixture(t)
	lock.Close()
	root := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations)
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	// These opaque private files are intentionally NOT completed history. A
	// cancelled walk must not return their prefix as a usable snapshot/absence.
	for i := 0; i < 8; i++ {
		if e := os.WriteFile(filepath.Join(root, fmt.Sprintf("opaque-%02d", i)), bytes.Repeat([]byte{byte(i)}, 64<<10), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return s, intrusionUpgradeInventory(t, s.Config.SystemRoot)
}

func TestIntrusionReceiptCancellationHasNoResultOrCommands(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(Config{StateDir: filepath.Join(t.TempDir(), "uncreated")})
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		t.Fatal("read issued native query")
		return "", nil
	}
	s.Config.Run = s.Config.Inspect
	r, e := s.intrusionJobReceiptContext(ctx, core.ID())
	if !errors.Is(e, context.Canceled) || !reflect.DeepEqual(r, core.IntrusionJobReceipt{}) {
		t.Fatal(r, e)
	}
	if _, e = os.Lstat(s.Config.StateDir); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("cancel created state", e)
	}
	m := http.NewServeMux()
	s.intrusionJobReceiptRoutes(m)
	out := httptest.NewRecorder()
	m.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/v1/software/intrusion-prevention/jobs/"+core.ID(), nil).WithContext(ctx))
	if out.Code != 503 || out.Header().Get("Cache-Control") != "no-store" || bytes.Contains(out.Body.Bytes(), []byte(`"state":"absent"`)) {
		t.Fatal(out.Code, out.Body.String())
	}
}

func TestIntrusionReceiptHistoryStopsBetweenFilesAndDiscardsPrefix(t *testing.T) {
	s, before := intrusionReceiptCancellationFiles(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	read := &intrusionReceiptCheckpointContext{Context: ctx, at: 16, checkpoint: cancel}
	image, e := s.intrusionBackendHistoryImageReadContext(read)
	if !errors.Is(e, context.Canceled) || image.Pins != nil || image.Data != nil || read.calls.Load() < 16 {
		t.Fatal("partial cancelled image", e, read.calls.Load())
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("cancelled read rewrote original files")
	}
	// Cancellation cannot make a FIFO/link safe or permit partial/unknown history.
	if _, e = s.intrusionBackendHistoryImageRead(); e != nil {
		t.Fatal("plain bounded read", e)
	}
	if e = s.intrusionBackendClosedHistoryAdmission(); e == nil {
		t.Fatal("opaque prefix became closed history")
	}
}

type intrusionReceiptCancelReader struct {
	r      io.Reader
	cancel context.CancelFunc
	calls  int
}

func (r *intrusionReceiptCancelReader) Read(b []byte) (int, error) {
	r.calls++
	n, e := r.r.Read(b)
	r.cancel()
	return n, e
}
func TestIntrusionReceiptReadCancellationDuringChunk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	native := &intrusionReceiptCancelReader{r: bytes.NewReader(bytes.Repeat([]byte("x"), 1<<20)), cancel: cancel}
	_, e := io.ReadAll(intrusionObservationReader{ctx, native})
	if !errors.Is(e, context.Canceled) || native.calls != 1 {
		t.Fatal("continued after chunk cancellation", native.calls, e)
	}
	// The actual pinned regular-file reader must return neither bytes nor an
	// existing pin after cancellation during its read/post-read checkpoints.
	d := t.TempDir()
	path := filepath.Join(d, "original")
	if e = os.WriteFile(path, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	c, stop := context.WithCancel(context.Background())
	defer stop()
	checkpoint := &intrusionReceiptCheckpointContext{Context: c, at: 3, checkpoint: stop}
	raw, pin, e := intrusionRejoinReadContext(checkpoint, root, "original", "original", 1024)
	if !errors.Is(e, context.Canceled) || raw != nil || pin.Exists {
		t.Fatal(raw, pin, e)
	}
	if got, e := os.ReadFile(path); e != nil || string(got) != "original" {
		t.Fatal("original changed", e)
	}
}

func TestIntrusionReceiptHistoryValidationHonorsCancellation(t *testing.T) {
	s, _ := intrusionReceiptCancellationFiles(t)
	image, e := s.intrusionBackendHistoryImageRead()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &intrusionReceiptCheckpointContext{Context: ctx, at: 3, checkpoint: cancel}
	if e = intrusionBackendHistoryValidateClosingContext(c, image, ""); !errors.Is(e, context.Canceled) {
		t.Fatal("validation lost cancellation", e)
	}
}

func TestIntrusionReceiptHTTPDisconnectStopsOriginalObservation(t *testing.T) {
	s, before := intrusionReceiptCancellationFiles(t)
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		t.Fatal("native query from receipt")
		return "", nil
	}
	s.Config.Run = s.Config.Inspect
	m := http.NewServeMux()
	s.intrusionJobReceiptRoutes(m)
	reached := make(chan struct{})
	finished := make(chan *httptest.ResponseRecorder, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Close the real transport after the server has accepted the request.
		// The separate pinned-file test exercises cancellation within a walk.
		close(reached)
		<-r.Context().Done()
		out := httptest.NewRecorder()
		m.ServeHTTP(out, r)
		finished <- out
	}))
	defer server.Close()
	conn, e := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_, e = fmt.Fprintf(conn, "GET /v1/software/intrusion-prevention/jobs/%s HTTP/1.1\r\nHost: localhost\r\n\r\n", core.ID())
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-reached:
	case <-time.After(2 * time.Second):
		t.Fatal("did not enter history walk")
	}
	if e = conn.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case out := <-finished:
		if out.Code != 503 || out.Header().Get("Cache-Control") != "no-store" || bytes.Contains(out.Body.Bytes(), []byte(`"state":"absent"`)) {
			t.Fatal(out.Code, out.Body.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receipt outlived disconnected client")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("disconnect changed original evidence")
	}
	lock, e := s.intrusionMutationLock()
	if e != nil {
		t.Fatal("reader retained SH lock", e)
	}
	lock.Close()
}

func TestIntrusionReceiptEarlierDeadlineReturnsNoSnapshot(t *testing.T) {
	s, before := intrusionReceiptCancellationFiles(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancel()
	start := time.Now()
	r, e := s.intrusionJobReceiptContext(ctx, core.ID())
	if !errors.Is(e, context.DeadlineExceeded) || !reflect.DeepEqual(r, core.IntrusionJobReceipt{}) || time.Since(start) > time.Second {
		t.Fatal(r, e, time.Since(start))
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("deadline changed history")
	}
}

// Actual private on-disk closure plus the fixed Root HTTP route. Service,
// ticket and kernel inputs during construction remain fixture adapters; this
// is not a native migration or installed Core/Root acceptance.
func TestIntrusionReceiptClosedTargetHTTPWithinCallerBudget(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	archive, e := c.s.intrusionBackendArchive(true)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(archive.Name(), c.g.ID+".json"), c.g.Preparation, 0600); e != nil {
		archive.Close()
		t.Fatal(e)
	}
	archive.Close()
	owner := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, owner)
	if e = c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	c.lock.Close()
	before := intrusionUpgradeInventory(t, c.s.Config.SystemRoot)
	c.s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		t.Fatal("historical HTTP issued native command")
		return "", nil
	}
	c.s.Config.Run = c.s.Config.Inspect
	mux := http.NewServeMux()
	c.s.intrusionJobReceiptRoutes(mux)
	readCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out := httptest.NewRecorder()
	start := time.Now()
	mux.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/v1/software/intrusion-prevention/jobs/"+c.g.ID, nil).WithContext(readCtx))
	elapsed := time.Since(start)
	var got core.IntrusionJobReceipt
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &got) != nil || got.JobID != c.g.ID || got.State != intrusionStartupTargetTerminalState || got.RecoveryJobID != owner || got.PlanSHA256 != hardeningJournalDigest(c.guard) || got.Version != "" || got.Settings != nil || readCtx.Err() != nil || elapsed >= 8*time.Second {
		t.Fatal("closed Root HTTP", out.Code, out.Body.String(), readCtx.Err(), elapsed)
	}
	if out.Header().Get("Cache-Control") != "no-store" || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SystemRoot)) {
		t.Fatal("HTTP observation rewrote original history")
	}
	t.Logf("private complete target closure via fixed Root HTTP: %s (8s caller limit)", elapsed)
}
