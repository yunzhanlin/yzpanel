//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func restoreProtocolFixture(t *testing.T) (string, string) {
	t.Helper()
	s, program := maintenanceFixture(t)
	dir := filepath.Dir(filepath.Dir(program))
	putMaintenance(t, filepath.Join(dir, "bin/panel"), []byte("owned fixture Core bytes"), 0755)
	putMaintenance(t, filepath.Join(dir, "RELEASE"), []byte("PANEL_FORMAT=1\nPANEL_VERSION=0.1.0-dev.632\nPANEL_OS=linux\nPANEL_ARCH="+runtime.GOARCH+"\n"), 0644)
	manifest := ""
	for _, path := range []string{"bin/panel-executor", "bin/panel", "RELEASE"} {
		b, e := os.ReadFile(filepath.Join(dir, path))
		if e != nil {
			t.Fatal(e)
		}
		d := sha256.Sum256(b)
		manifest += hex.EncodeToString(d[:]) + "  " + path + "\n"
	}
	putMaintenance(t, filepath.Join(dir, "SHA256SUMS"), []byte(manifest), 0644)
	return s.Config.SystemRoot, program
}

func TestMySQLRestoreProtocolBindsBothInstalledProgramsAndLease(t *testing.T) {
	root, self := restoreProtocolFixture(t)
	lease, v, e := mysqlRestoreProtocolAt(root, self)
	if e != nil {
		t.Fatal(e)
	}
	defer lease.Close()
	if !core.ValidDatabaseRestoreRuntime(&v) || v.Release != "0.1.0-dev.632" {
		t.Fatal(v)
	}
	fd, e := unix.Open(filepath.Join(root, "opt/panel/releases/.release.lock"), unix.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e == nil {
		t.Fatal("update could replace matched programs during restore")
	}
	_, op := wholeNoWorkFixture(t)
	op.RestoreRuntime = &v
	run, e := mysqlRestoreProtocolLeaseAt(root, self, op)
	if e != nil {
		t.Fatal(e)
	}
	run.Close()
	changed := v
	changed.CoreSHA256 = core.Hash("other Core")
	op.RestoreRuntime = &changed
	if run, e = mysqlRestoreProtocolLeaseAt(root, self, op); e == nil {
		run.Close()
		t.Fatal("old/mixed Core admitted")
	}
	changed = v
	changed.ExecutorSHA256 = core.Hash("other executor")
	op.RestoreRuntime = &changed
	if run, e = mysqlRestoreProtocolLeaseAt(root, self, op); e == nil {
		run.Close()
		t.Fatal("old/mixed CLI admitted")
	}
}

func TestMySQLRestoreProtocolRejectsChangedPackageAndMetadata(t *testing.T) {
	for _, kind := range []string{"Core-bytes", "Core-link", "Core-hardlink", "RELEASE-bytes", "RELEASE-arch", "RELEASE-version", "duplicate-core", "missing-core", "invalid-protocol", "uninstalled"} {
		t.Run(kind, func(t *testing.T) {
			root, self := restoreProtocolFixture(t)
			dir := filepath.Dir(filepath.Dir(self))
			manifest := filepath.Join(dir, "SHA256SUMS")
			switch kind {
			case "Core-bytes":
				putMaintenance(t, filepath.Join(dir, "bin/panel"), []byte("changed Core"), 0755)
			case "Core-link":
				p := filepath.Join(dir, "bin/panel")
				if e := os.Rename(p, p+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(p+".old", p); e != nil {
					t.Fatal(e)
				}
			case "Core-hardlink":
				if e := os.Link(filepath.Join(dir, "bin/panel"), filepath.Join(dir, "bin/panel.old")); e != nil {
					t.Fatal(e)
				}
			case "RELEASE-bytes":
				putMaintenance(t, filepath.Join(dir, "RELEASE"), []byte("PANEL_FORMAT=1\n"), 0644)
			case "RELEASE-arch", "RELEASE-version":
				b, e := os.ReadFile(filepath.Join(dir, "RELEASE"))
				if e != nil {
					t.Fatal(e)
				}
				if kind == "RELEASE-arch" {
					b = []byte(strings.ReplaceAll(string(b), "PANEL_ARCH="+runtime.GOARCH, "PANEL_ARCH=foreign"))
				} else {
					b = []byte(strings.ReplaceAll(string(b), "0.1.0-dev.632", "0.1.0-dev.999"))
				}
				putMaintenance(t, filepath.Join(dir, "RELEASE"), b, 0644)
				s, e := os.ReadFile(manifest)
				if e != nil {
					t.Fatal(e)
				}
				lines := strings.Split(strings.TrimSpace(string(s)), "\n")
				for i, line := range lines {
					if strings.HasSuffix(line, "  RELEASE") {
						lines[i] = fmt.Sprintf("%x  RELEASE", sha256.Sum256(b))
					}
				}
				putMaintenance(t, manifest, []byte(strings.Join(lines, "\n")+"\n"), 0644)
			case "duplicate-core":
				s, e := os.ReadFile(manifest)
				if e != nil {
					t.Fatal(e)
				}
				putMaintenance(t, manifest, append(s, []byte(core.Hash("duplicate")+"  bin/panel\n")...), 0644)
			case "missing-core":
				s, e := os.ReadFile(manifest)
				if e != nil {
					t.Fatal(e)
				}
				lines := []string{}
				for _, line := range strings.Split(string(s), "\n") {
					if !strings.HasSuffix(line, "  bin/panel") {
						lines = append(lines, line)
					}
				}
				putMaintenance(t, manifest, []byte(strings.Join(lines, "\n")), 0644)
			case "uninstalled":
				self = "/tmp/foreign-program"
			}
			if kind == "invalid-protocol" {
				_, op := wholeNoWorkFixture(t)
				op.RestoreRuntime = &core.DatabaseRestoreRuntime{Format: 2}
				if f, e := mysqlRestoreProtocolLeaseAt(root, self, op); e == nil {
					f.Close()
					t.Fatal("unknown protocol admitted")
				}
				return
			}
			if lease, _, e := mysqlRestoreProtocolAt(root, self); e == nil {
				lease.Close()
				t.Fatal("changed package admitted")
			}
		})
	}
}
