//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestNFSOwnedNativeClientMount(t *testing.T) {
	if os.Getenv("PANEL_QA_NFS_LOOPBACK") != "1" {
		t.Skip("explicit isolated AMD64 NFS runtime fixture required")
	}
	host, err := os.Hostname()
	if err != nil || host != "lima-qa857clean-u22amd" || os.Geteuid() != 0 {
		t.Fatal("requires the isolated AMD64 application guest")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	if err = installPrivateNFSRuntime(ctx); err != nil {
		t.Fatal("could not prepare the verified native NFS runtime", err)
	}
	svc := New(Config{})
	runtime, err := svc.nfsRuntime()
	if err != nil || runtime.Format != 2 {
		t.Fatal("private NFS server and client source not verified", err)
	}
	root, err := os.MkdirTemp("/var/tmp", "panel-qa-nfs-loopback.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err = os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "exports", "qa-share")
	recovery := filepath.Join(root, "recovery")
	for _, path := range []string{dir, recovery} {
		if err = os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	marker := "nfs-private-roundtrip-" + core.ID()
	if err = os.WriteFile(filepath.Join(dir, "marker.txt"), []byte(marker), 0644); err != nil {
		t.Fatal(err)
	}
	temporary, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := temporary.Addr().(*net.TCPAddr).Port
	if err = temporary.Close(); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err = unix.Stat(dir, &stat); err != nil {
		t.Fatal(err)
	}
	v := defaultNFSServerConfig()
	v.Port = port
	v.Exports = []nfsExport{{
		ID: "qa-share", SiteID: core.ID(), Path: "qa-share", Clients: []string{"127.0.0.1"},
		ReadOnly: true, ExportID: 77, UID: 65534, GID: 65534, Device: uint64(stat.Dev), Inode: stat.Ino,
	}}
	config, err := renderNFSServer(v, runtime.LibraryDir)
	if err != nil {
		t.Fatal(err)
	}
	config = strings.NewReplacer(nfsServerRun+"/exports/", root+"/exports/",
		"/var/lib/panel-executor/nfs-server-recovery", recovery).Replace(config)
	configPath := filepath.Join(root, "ganesha.conf")
	if err = os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	unit := "panel-qa-nfs-" + core.ID()[:12] + ".service"
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer stopCancel()
		if t.Failed() {
			if raw, e := os.ReadFile(filepath.Join(root, "ganesha.log")); e == nil {
				t.Log(string(raw[max(0, len(raw)-3500):]))
			}
		}
		if out, err := RunCommand(stopCtx, "/usr/bin/systemctl", "stop", unit); err != nil {
			t.Error("private NFS service cleanup", err, out)
		}
	})
	if out, err := RunCommand(ctx, "/usr/bin/systemd-run", "--unit="+unit, "--collect",
		"--property=BindPaths="+recovery+":/var/lib/nfs/ganesha", "--property=TimeoutStopSec=8",
		"--setenv=LANG=C", "--setenv=LD_LIBRARY_PATH="+runtime.LibraryDir, "--setenv=LD_PRELOAD="+runtime.Shim,
		runtime.Binary, "-F", "-f", configPath, "-p", filepath.Join(root, "ganesha.pid"), "-L", filepath.Join(root, "ganesha.log")); err != nil {
		t.Fatal("could not run the private NFS service", err, out)
	}
	endpoint := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	for i := 0; i < 30; i++ {
		probe, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		err = nfsRPCNull(probe, endpoint)
		stop()
		if err == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("private NFS daemon did not answer", err)
	}

	id := "nfsqa-" + core.ID()[:12]
	m := nfsMount{ID: id, Source: "127.0.0.1:/qa-share", ReadOnly: true, Port: port}
	target := "/srv/panel/nfs/" + id
	if err = os.MkdirAll("/srv/panel/nfs", 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Unmount(target, 0); err != nil && err != unix.EINVAL {
			t.Error("private mount cleanup", err)
		}
		if err := os.Remove(target); err != nil {
			t.Error("private mount directory cleanup", err)
		}
	})
	program, args, err := nfsClientMountCommand(runtime, m)
	if err != nil {
		t.Fatal(err)
	}
	mountContext, stop := context.WithTimeout(ctx, 25*time.Second)
	defer stop()
	if output, err := exec.CommandContext(mountContext, program, args...).CombinedOutput(); err != nil {
		t.Fatalf("private signed client could not mount own share: %v %s", err, output)
	}
	if present, err := svc.nfsMountStatus(m); err != nil || !present {
		t.Fatal("live kernel state differs from requested NFS file system contract", err)
	}
	if info, err := os.Stat(filepath.Join(recovery, "v4recov")); err != nil || !info.IsDir() {
		t.Fatal("native Ganesha did not initialize the private recovery location", err)
	}
	if content, err := os.ReadFile(filepath.Join(target, "marker.txt")); err != nil || string(content) != marker {
		t.Fatal("real clients could not read the exported fixture", err)
	}
	file, err := os.OpenFile(filepath.Join(target, "attempt.txt"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err == nil {
		file.Close()
		t.Fatal("the read-only mount allowed creation")
	}
	if !errors.Is(err, unix.EROFS) {
		t.Fatal("expected kernel read-only filesystem refusal", err)
	}
	m.Port++
	if present, err := svc.nfsMountStatus(m); err == nil || !present {
		t.Fatal("an existing mount was mistaken for the differently configured port", err)
	}
	if err := unix.Unmount(target, 0); err != nil {
		t.Fatal("ordinary unmount failed", err)
	}
	m.Port--
	if present, err := svc.nfsMountStatus(m); err != nil || present {
		t.Fatal("kernel still reports an active mount after unmount", err)
	}
	t.Log("AMD64 native Ganesha and verified mount helper served real content, enforced read-only/NFSv4.2 TCP hard mount, rejected mismatched port and unmounted normally")
}
