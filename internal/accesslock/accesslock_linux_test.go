//go:build linux

package accesslock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommitLockWaitCancellationAndSameInode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root-owned runtime lock requires Linux root")
	}
	path := filepath.Join(t.TempDir(), "commit.lock")
	first, err := Lock(context.Background(), path, os.Getgid(), true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if blocked, err := Lock(ctx, path, os.Getgid(), false); !errors.Is(err, context.DeadlineExceeded) {
		if blocked != nil {
			blocked.Close()
		}
		t.Fatal("second process was not blocked", err)
	}
	first.Close()
	next, err := Lock(context.Background(), path, os.Getgid(), false)
	if err != nil {
		t.Fatal("cancelled waiter leaked lock", err)
	}
	defer next.Close()
	st, _ := next.Stat()
	if st.Mode().Perm() != 0660 || st.Size() != 0 {
		t.Fatal("wrong coordination file", st)
	}
}

func TestCommitLockRejectsUnsafeRuntimeInodes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root-owned runtime lock requires Linux root")
	}
	for _, fault := range []string{"symlink", "hardlink", "mode", "parent", "content", "group"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "commit.lock")
			f, err := Lock(context.Background(), path, os.Getgid(), true)
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			switch fault {
			case "symlink":
				os.Rename(path, path+".saved")
				os.Symlink(path+".saved", path)
			case "hardlink":
				os.Link(path, path+".saved")
			case "mode":
				os.Chmod(path, 0666)
			case "parent":
				os.Chmod(dir, 0770)
			case "content":
				os.WriteFile(path, []byte("operator changed"), 0660)
			case "group":
				os.Chown(path, 0, os.Getgid()+1)
			}
			if got, err := Lock(context.Background(), path, os.Getgid(), true); err == nil {
				got.Close()
				t.Fatal("unsafe inode accepted", fault)
			}
		})
	}
}
