//go:build linux

package executor

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInstalledExecutorLeaseRejectsChangedAndForeignInputs(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-executable", "changed-program", "wrong-checksum", "duplicate-checksum", "no-checksum", "program-link", "program-hardlink", "program-fifo", "program-empty", "program-owner", "manifest-link", "manifest-hardlink", "manifest-oversize", "release-link", "release-hardlink", "release-fifo", "release-owner", "release-writable", "release-data", "parent-link", "parent-writable", "current-ordinary", "current-owner"} {
		t.Run(kind, func(t *testing.T) {
			s, program := maintenanceFixture(t)
			root := s.Config.SystemRoot
			manifest := filepath.Join(filepath.Dir(filepath.Dir(program)), "SHA256SUMS")
			lock := filepath.Join(root, "opt/panel/releases/.release.lock")
			current := filepath.Join(root, "opt/panel/current")
			link := func(p string) {
				t.Helper()
				if e := os.Rename(p, p+".hold"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(p+".hold", p); e != nil {
					t.Fatal(e)
				}
			}
			hardlink := func(p string) {
				t.Helper()
				if e := os.Link(p, p+".hold"); e != nil {
					t.Fatal(e)
				}
			}
			fifo := func(p string) {
				t.Helper()
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if e := unix.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			}
			chown := func(p string) {
				t.Helper()
				if e := os.Lchown(p, 65534, 65534); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "wrong-executable":
				program = os.Args[0]
			case "changed-program":
				putMaintenance(t, program, []byte("foreign edit"), 0755)
			case "wrong-checksum":
				putMaintenance(t, manifest, []byte(strings.Repeat("0", 64)+"  bin/panel-executor\n"), 0644)
			case "duplicate-checksum":
				b, e := os.ReadFile(manifest)
				if e != nil {
					t.Fatal(e)
				}
				putMaintenance(t, manifest, append(b, b...), 0644)
			case "no-checksum":
				putMaintenance(t, manifest, []byte("other files only\n"), 0644)
			case "program-link":
				link(program)
			case "program-hardlink":
				hardlink(program)
			case "program-fifo":
				fifo(program)
			case "program-empty":
				putMaintenance(t, program, nil, 0755)
			case "program-owner":
				chown(program)
			case "manifest-link":
				link(manifest)
			case "manifest-hardlink":
				hardlink(manifest)
			case "manifest-oversize":
				putMaintenance(t, manifest, bytes.Repeat([]byte("x"), (4<<20)+1), 0644)
			case "release-link":
				link(lock)
			case "release-hardlink":
				hardlink(lock)
			case "release-fifo":
				fifo(lock)
			case "release-owner":
				chown(lock)
			case "release-data":
				putMaintenance(t, lock, []byte("foreign lock contents"), 0600)
			case "release-writable":
				if e := os.Chmod(lock, 0660); e != nil {
					t.Fatal(e)
				}
			case "parent-link":
				link(filepath.Dir(program))
			case "parent-writable":
				if e := os.Chmod(filepath.Dir(program), 0770); e != nil {
					t.Fatal(e)
				}
			case "current-ordinary":
				if e := os.Remove(current); e != nil {
					t.Fatal(e)
				}
				putMaintenance(t, current, []byte("foreign"), 0644)
			case "current-owner":
				chown(current)
			}
			f, _, e := installedExecutorLeaseAt(root, program)
			if f != nil {
				f.Close()
			}
			if kind == "valid" && e != nil || kind != "valid" && e == nil {
				t.Fatal(kind, e)
			}
		})
	}
}

type installedFixtureWriter func([]byte) (int, error)

func (f installedFixtureWriter) Write(b []byte) (int, error) { return f(b) }

func TestInstalledExecutorInputCannotChangeDuringHashing(t *testing.T) {
	for _, kind := range []string{"content", "mode", "replacement", "truncation"} {
		t.Run(kind, func(t *testing.T) {
			s, program := maintenanceFixture(t)
			changed := false
			w := installedFixtureWriter(func(b []byte) (int, error) {
				if !changed {
					changed = true
					switch kind {
					case "content":
						putMaintenance(t, program, []byte(strings.Repeat("a", len(b))), 0755)
					case "mode":
						if e := os.Chmod(program, 0700); e != nil {
							t.Fatal(e)
						}
					case "replacement":
						if e := os.Rename(program, program+".original"); e != nil {
							t.Fatal(e)
						}
						putMaintenance(t, program, b, 0755)
					case "truncation":
						if e := os.Truncate(program, 1); e != nil {
							t.Fatal(e)
						}
					}
				}
				return len(b), nil
			})
			if e := streamInstalledInput(s.Config.SystemRoot, "/opt/panel/releases/0.1.0-dev.632/bin/panel-executor", 256<<20, w); e == nil {
				t.Fatal("modified installed bytes accepted")
			}
		})
	}
}

func TestInstalledExecutorInputReadIsBounded(t *testing.T) {
	s, program := maintenanceFixture(t)
	if e := streamInstalledInput(s.Config.SystemRoot, "/opt/panel/releases/0.1.0-dev.632/bin/panel-executor", 1, io.Discard); e == nil {
		t.Fatal("over-limit program accepted")
	}
	if _, _, e := installedExecutorLeaseAt(s.Config.SystemRoot+"/../foreign", program); e == nil {
		t.Fatal("unclean root accepted")
	}
}
