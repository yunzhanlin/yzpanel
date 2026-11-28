//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"local/panel/internal/core"
)

func TestParseMySQLConnections(t *testing.T) {
	if count, err := parseMySQLConnections("Threads_connected\t12"); err != nil || count != 12 {
		t.Fatalf("count=%d err=%v", count, err)
	}
	for _, raw := range []string{"12", "Threads_running\t12", "Threads_connected\t-1", "Threads_connected\t1000001", "Threads_connected\tNaN", "Threads_connected\t2\textra"} {
		if _, err := parseMySQLConnections(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestMySQLInspectionDefersToInstanceJobLock(t *testing.T) {
	fs, job := maintenanceAuthorityFixture(t, "completed")
	id, other := job.Operation.Server.ID, core.ID()
	jobLock, err := mysqlMaintenanceStateLockAt(fs.Jobs, id+".lock", syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer jobLock.Close()
	if lock, err := lockMySQLInspectionAt(fs.Jobs, id); !errors.Is(err, errMySQLInspectionDeferred) {
		if lock != nil {
			lock.Close()
		}
		t.Fatalf("inspection did not defer to job lock: %v", err)
	}
	unrelated, err := lockMySQLInspectionAt(fs.Jobs, other)
	if err != nil {
		t.Fatalf("unrelated instance blocked: %v", err)
	}
	unrelated.Close()
	info, err := os.Lstat(filepath.Join(fs.Jobs, other+".lock"))
	if err != nil || privateBackupEntry(info, false) != nil {
		t.Fatalf("first observation did not create a private instance lock: %v", err)
	}
	recovered, err := lockMySQLInspectionAt(filepath.Join(fs.State, "recovered-jobs"), core.ID())
	if err != nil {
		t.Fatalf("offline recovery without a job directory: %v", err)
	}
	recovered.Close()
	if err = jobLock.Close(); err != nil {
		t.Fatal(err)
	}
	inspection, err := lockMySQLInspectionAt(fs.Jobs, id)
	if err != nil {
		t.Fatalf("inspection did not resume after job: %v", err)
	}
	defer inspection.Close()
	if lock, err := mysqlMaintenanceStateLockAt(fs.Jobs, id+".lock", syscall.LOCK_EX); err == nil {
		lock.Close()
		t.Fatal("job acquired exclusive lock during SQL inspection")
	}
}
