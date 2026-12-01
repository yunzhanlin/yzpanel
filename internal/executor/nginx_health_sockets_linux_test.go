//go:build linux

package executor

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestClearStaleNginxHealthSocket(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const name = "health.sock"
	path := filepath.Join(dir, name)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetUnlinkOnClose(false)
	original, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = clearStaleNginxHealthSocket(root, name); err != nil {
		t.Fatal(err)
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(original, current) {
		t.Fatal("active listener changed", err)
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err = clearStaleNginxHealthSocket(root, name); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("closed socket was not cleared", err)
	}
	if err = clearStaleNginxHealthSocket(root, name); err != nil {
		t.Fatal("absent socket", err)
	}
}

func TestClearStaleNginxHealthSocketPreservesBoundSocketAndOtherPaths(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	path := filepath.Join(dir, "bound.sock")
	if err = syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "file.sock"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("file.sock", filepath.Join(dir, "link.sock")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bound.sock", "file.sock", "link.sock"} {
		before, err := root.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = clearStaleNginxHealthSocket(root, name); err != nil {
			t.Fatal(err)
		}
		after, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("original %s changed: %v", name, err)
		}
	}
}
