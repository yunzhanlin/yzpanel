//go:build linux

package executor

import (
	"context"
	"testing"
	"time"
)

// Reproduce a legitimate worker that outlives the ordinary command deadline.
// The packaging contract separately pins the real dispatcher to this bounded
// runner; no service, executable or production path is replaced for this test.
func TestFTPCompilerCommandWaitOutlivesDefaultAndHonorsParent(t *testing.T) {
	started := time.Now()
	if _, err := RunCommand(context.Background(), "/bin/sleep", "21"); err == nil || time.Since(started) < 19*time.Second {
		t.Fatalf("ordinary command did not reproduce the original 20-second cut-off: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	started = time.Now()
	if _, err := RunCommandWithTimeout(ctx, 8*time.Minute, "/bin/sleep", "21"); err != nil || time.Since(started) < 20*time.Second {
		t.Fatalf("bounded build wait cut off a legitimate delayed worker: %v", err)
	}
	short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	started = time.Now()
	if _, err := RunCommandWithTimeout(short, 8*time.Minute, "/bin/sleep", "21"); err == nil || short.Err() != context.DeadlineExceeded || time.Since(started) > 5*time.Second {
		t.Fatalf("build wait did not retain the shorter parent deadline: %v", err)
	}
}
