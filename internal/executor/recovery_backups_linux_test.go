//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func backupRecoveryHash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func backupRecoveryDirectory(t *testing.T) (string, *os.File) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("Root immutable backup publication")
	}
	p := t.TempDir()
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := openPrivateBackupRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return p, f
}

func TestRecoveryBackupsAtomicPublicationAndReadOnlyReplay(t *testing.T) {
	p, dir := backupRecoveryDirectory(t)
	data := []byte("authenticated original archive")
	err := recoveryBackupPublish(context.Background(), dir, "probe.sql", bytes.NewReader(data), int64(len(data)), backupRecoveryHash(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(p, "probe.sql"))
	// Replay must never even read an untrusted replacement source.
	err = recoveryBackupPublish(context.Background(), dir, "probe.sql", bytes.NewReader([]byte("different source")), int64(len(data)), backupRecoveryHash(data), func(string) error { t.Fatal("replay mutated file"); return nil })
	after, _ := os.Stat(filepath.Join(p, "probe.sql"))
	if err != nil || !os.SameFile(st, after) || st.Mode().Perm() != 0600 {
		t.Fatal("read-only replay changed identity", err)
	}
}

func TestRecoveryBackupsRefuseChangedAndLinkedDestinations(t *testing.T) {
	for _, kind := range []string{"changed", "symlink", "hardlink", "permission", "directory"} {
		t.Run(kind, func(t *testing.T) {
			p, dir := backupRecoveryDirectory(t)
			data := []byte("original content")
			file := filepath.Join(p, "probe.sql")
			var err error
			if kind == "directory" {
				err = os.Mkdir(file, 0700)
			} else if kind == "symlink" {
				err = os.Symlink("unknown.sql", file)
			} else {
				b := data
				if kind == "changed" {
					b = []byte("modified content")
				}
				err = os.WriteFile(file, b, 0600)
				if err == nil && kind == "hardlink" {
					err = os.Link(file, filepath.Join(p, "second.sql"))
				}
				if err == nil && kind == "permission" {
					err = os.Chmod(file, 0640)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.Lstat(file)
			err = recoveryBackupPublish(context.Background(), dir, "probe.sql", bytes.NewReader(data), int64(len(data)), backupRecoveryHash(data), nil)
			after, _ := os.Lstat(file)
			if err == nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("changed destination replaced")
			}
		})
	}
}

func TestRecoveryBackupsRejectSourceDigestBeforePublishing(t *testing.T) {
	for _, kind := range []string{"digest", "short", "long", "cancelled", "traversal"} {
		t.Run(kind, func(t *testing.T) {
			p, dir := backupRecoveryDirectory(t)
			data, source, name := []byte("original"), []byte("original"), "probe.sql"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "digest":
				source = []byte("modified")
			case "short":
				source = []byte("short")
			case "long":
				source = []byte("original extra")
			case "cancelled":
				cancel()
			case "traversal":
				name = "../probe.sql"
			}
			if recoveryBackupPublish(ctx, dir, name, bytes.NewReader(source), int64(len(data)), backupRecoveryHash(data), nil) == nil {
				t.Fatal("bad source accepted")
			}
			files, _ := os.ReadDir(p)
			if len(files) != 0 {
				t.Fatal("partial file published")
			}
		})
	}
}

func TestRecoveryBackupsSIGKILLPublicationBoundary(t *testing.T) {
	if p := os.Getenv("PANEL_BACKUP_RECOVERY_CHILD"); p != "" {
		dir, err := openPrivateBackupRoot(p)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		data := []byte("original authenticated bytes")
		err = recoveryBackupPublish(context.Background(), dir, "probe.sql", bytes.NewReader(data), int64(len(data)), backupRecoveryHash(data), func(step string) error {
			if step == os.Getenv("PANEL_BACKUP_RECOVERY_KILL") {
				return unix.Kill(os.Getpid(), unix.SIGKILL)
			}
			return nil
		})
		t.Fatal("child should be killed", err)
	}
	for _, step := range []string{"before-publication", "after-publication"} {
		t.Run(step, func(t *testing.T) {
			p, dir := backupRecoveryDirectory(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryBackupsSIGKILLPublicationBoundary$")
			cmd.Env = append(os.Environ(), "PANEL_BACKUP_RECOVERY_CHILD="+p, "PANEL_BACKUP_RECOVERY_KILL="+step)
			out, err := cmd.CombinedOutput()
			var exited *exec.ExitError
			if !errors.As(err, &exited) || exited.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("not killed: %v %s", err, out)
			}
			files, _ := os.ReadDir(p)
			want := 0
			if step == "after-publication" {
				want = 1
			}
			if len(files) != want {
				t.Fatal("partial or missing publication")
			}
			data := []byte("original authenticated bytes")
			if err = recoveryBackupPublish(context.Background(), dir, "probe.sql", bytes.NewReader(data), int64(len(data)), backupRecoveryHash(data), nil); err != nil {
				t.Fatal("resume failed", err)
			}
			got, err := os.ReadFile(filepath.Join(p, "probe.sql"))
			if err != nil || !bytes.Equal(data, got) {
				t.Fatal("resume content differs")
			}
		})
	}
}

func TestRecoveryBackupsDeletionMarkerIsNotResurrected(t *testing.T) {
	p, _ := backupRecoveryDirectory(t)
	old := siteBackups
	siteBackups = p
	t.Cleanup(func() { siteBackups = old })
	m := recoverySetMember{Kind: "site", Site: &core.SiteBackup{ID: strings.Repeat("a", 32), SiteID: strings.Repeat("b", 32), Format: "zip", SHA256: strings.Repeat("c", 64)}}
	m.Path = "backups/sites/" + m.Site.SiteID + "/" + m.Site.ID + ".zip"
	// The test root is deliberately named differently; use the production name.
	base := filepath.Join(p, "sites")
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	siteBackups = base
	plan, err := recoveryBackupDestination(m)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := createPrivateBackupDirectory(base, m.Site.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	dir.Close()
	if err = os.WriteFile(filepath.Join(base, m.Site.SiteID, ".deleted-"+m.Site.ID+".json"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if recoveryBackupPreflight(context.Background(), m, plan) == nil {
		t.Fatal("deletion marker ignored")
	}
}
