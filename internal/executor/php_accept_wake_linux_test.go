//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const wakeTestID = "0123456789abcdef0123456789abcdef"

func TestPHPWakeSocketQueueBoundaries(t *testing.T) {
	line := func(instance, waiting, inode string) string {
		return "u_str LISTEN " + waiting + " 4096 /run/panel-php-" + instance + "/fpm.sock " + inode + " * 0\n"
	}
	valid := wakeTestID + "-php-8.4.25"
	for _, version := range []string{"php-8.2.33", "php-8.3.33", "php-8.4.25", "php-8.5.10"} {
		for _, suffix := range []string{"", "-cfg-0123456789abcdef01234567"} {
			id := wakeTestID + "-" + version + suffix
			q, err := parsePHPAcceptQueues(line(id, "1", "234"))
			if err != nil || len(q) != 1 || q[0].instance != id || q[0].inode != 234 {
				t.Fatal("known pool rejected", id, err)
			}
		}
	}
	for _, foreign := range []string{"bad-php-8.4.25", wakeTestID + "-nginx-1.28.0", wakeTestID + "-php-99.0", valid + "-cfg-abc", valid + "/../../escape", valid + "-cfg-0123456789abcdef0123456z"} {
		q, err := parsePHPAcceptQueues(line(foreign, "1", "234"))
		if err != nil || len(q) != 0 {
			t.Fatal("foreign socket admitted", foreign)
		}
	}
	for _, raw := range []string{line(valid, "1", "234") + line(valid, "0", "235"), line(valid, "-1", "234"), line(valid, "65536", "234"), line(valid, "1", "0"), line(valid, "x", "234"), line(valid, "1", "x"), strings.Repeat("x", 1024*1024+1)} {
		if _, err := parsePHPAcceptQueues(raw); err == nil {
			t.Fatal("invalid queue accepted")
		}
	}
	q, err := parsePHPAcceptQueues(line(valid, "0", "234"))
	if err != nil || len(q) != 0 {
		t.Fatal("healthy idle listener treated as stalled")
	}
	var many strings.Builder
	for i := 0; i < 2049; i++ {
		many.WriteString(line(fmt.Sprintf("%032x-php-8.4.25", i), "1", "234"))
	}
	if _, err = parsePHPAcceptQueues(many.String()); err == nil {
		t.Fatal("socket count unbounded")
	}
}

func wakeTrustedTestDir(t *testing.T) (*os.File, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires actual root-owned Linux fixtures")
	}
	path := t.TempDir()
	dir, err := openMariaDBCredentialRoot(path)
	if err != nil {
		t.Fatal("TMPDIR must have trusted root-owned, non-writable ancestors", err)
	}
	t.Cleanup(func() { dir.Close() })
	return dir, path
}

func TestPHPWakeBindingAndConfigurationTrust(t *testing.T) {
	dir, path := wakeTrustedTestDir(t)
	site := core.Site{ID: wakeTestID, PHPVersionID: "php-8.4.25"}
	raw, _ := json.Marshal(site)
	binding := filepath.Join(path, wakeTestID+".json")
	if err := os.WriteFile(binding, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := phpWakeReadSite(dir, core.PHPInstanceID(site)); err != nil {
		t.Fatal(err)
	}
	settings := core.DefaultPHPSettings()
	settings.ProcessManager = "ondemand"
	site.Settings.PHP = &settings
	raw, _ = json.Marshal(site)
	os.WriteFile(binding, raw, 0600)
	if _, _, err := phpWakeReadSite(dir, core.PHPInstanceID(site)); err != nil {
		t.Fatal("explicit ondemand rejected", err)
	}
	settings.ProcessManager = "dynamic"
	raw, _ = json.Marshal(site)
	os.WriteFile(binding, raw, 0600)
	if _, _, err := phpWakeReadSite(dir, core.PHPInstanceID(site)); err == nil {
		t.Fatal("dynamic pool admitted")
	}
	settings.ProcessManager = "ondemand"
	raw, _ = json.Marshal(site)
	for _, bad := range [][]byte{append(append([]byte{}, raw...), []byte(" {}")...), []byte(`{"id":"` + wakeTestID + `","php_version_id":"php-8.4.25","unknown":true}`)} {
		os.WriteFile(binding, bad, 0600)
		if _, _, err := phpWakeReadSite(dir, core.PHPInstanceID(site)); err == nil {
			t.Fatal("invalid binding admitted")
		}
	}
	os.WriteFile(binding, raw, 0600)
	os.Chmod(binding, 0640)
	if _, _, err := phpWakeReadSite(dir, core.PHPInstanceID(site)); err == nil {
		t.Fatal("non-private binding admitted")
	}
	if _, _, err := phpWakeReadSite(dir, "short"); err == nil {
		t.Fatal("short instance admitted")
	}
	conf := filepath.Join(path, "fpm.conf")
	for _, mode := range []os.FileMode{0600, 0640} {
		os.WriteFile(conf, []byte("managed config\n"), mode)
		os.Chmod(conf, mode)
		if b, err := phpWakeReadConfig(dir); err != nil || string(b) != "managed config\n" {
			t.Fatal("managed mode refused", mode, err)
		}
	}
	for _, kind := range []string{"world-readable", "group-writable", "foreign-owner", "hardlink", "symlink", "fifo", "empty", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			os.Remove(conf)
			if err := os.WriteFile(conf, []byte("original"), 0640); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "world-readable":
				os.Chmod(conf, 0644)
			case "group-writable":
				os.Chmod(conf, 0660)
			case "foreign-owner":
				os.Chown(conf, 33, 33)
			case "hardlink":
				if err := os.Link(conf, filepath.Join(path, "hardlinked")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				os.Remove(conf)
				os.Symlink(binding, conf)
			case "fifo":
				os.Remove(conf)
				unix.Mkfifo(conf, 0600)
			case "empty":
				os.WriteFile(conf, nil, 0640)
			case "oversized":
				os.WriteFile(conf, make([]byte, 131073), 0640)
			}
			if _, err := phpWakeReadConfig(dir); err == nil {
				t.Fatal("untrusted config admitted")
			}
		})
	}
}

func TestPHPWakeRequiresActiveExactUnit(t *testing.T) {
	site := core.Site{ID: wakeTestID, PHPVersionID: "php-8.4.25"}
	valid := "MainPID=42\nActiveState=active\nSubState=running\nControlGroup=" + poolControlGroup(site) + "\n"
	if pid, err := phpWakeUnitPID(valid, site); err != nil || pid != 42 {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(valid, "active", "inactive", 1), strings.Replace(valid, "running", "start", 1), strings.Replace(valid, "MainPID=42", "MainPID=0", 1), strings.Replace(valid, poolControlGroup(site), "/foreign", 1), valid + "ControlGroup=\n", "ControlGroup=\n" + valid, valid + "Extra=foo\n", strings.Replace(valid, "MainPID=42", "MainPID=oops", 1)} {
		if _, err := phpWakeUnitPID(bad, site); err == nil {
			t.Fatal("untrusted unit admitted")
		}
	}
}

func TestPHPWakeRequiresRootMasterNoChildrenAndSocketOwnership(t *testing.T) {
	_, root := wakeTrustedTestDir(t)
	pid := 42
	proc := filepath.Join(root, "proc", "42")
	exe := filepath.Join(root, "bin", "php-fpm")
	group := "/system.slice/managed.service"
	for _, dir := range []string{filepath.Join(proc, "task", "42"), filepath.Join(proc, "fd"), filepath.Dir(exe)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(exe, []byte("trusted fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	os.Symlink(exe, filepath.Join(proc, "exe"))
	os.Symlink("socket:[234]", filepath.Join(proc, "fd", "7"))
	statFields := strings.Fields("S " + strings.Repeat("0 ", 23))
	statFields[19] = "1234"
	statText := func() string { return "42 (php-fpm: master process) " + strings.Join(statFields, " ") }
	reset := func() {
		os.Chown(proc, 0, 0)
		statFields[0] = "S"
		statFields[19] = "1234"
		os.WriteFile(filepath.Join(proc, "stat"), []byte(statText()), 0600)
		os.WriteFile(filepath.Join(proc, "cgroup"), []byte("0::"+group+"\n"), 0600)
		os.WriteFile(filepath.Join(proc, "task", "42", "children"), nil, 0600)
		os.Remove(filepath.Join(proc, "fd", "7"))
		os.Symlink("socket:[234]", filepath.Join(proc, "fd", "7"))
		os.Chmod(exe, 0700)
	}
	reset()
	if start, err := phpWakeMasterIdentity(filepath.Join(root, "proc"), pid, group, exe, 234); err != nil || start != 1234 {
		t.Fatal("valid master rejected", start, err)
	}
	for _, kind := range []string{"foreign-master", "stopped", "uninterruptible", "zero-start", "children", "cgroup", "socket", "writable-executable", "different-executable"} {
		t.Run(kind, func(t *testing.T) {
			reset()
			expected := exe
			switch kind {
			case "foreign-master":
				os.Chown(proc, 33, 33)
			case "stopped":
				statFields[0] = "T"
				os.WriteFile(filepath.Join(proc, "stat"), []byte(statText()), 0600)
			case "uninterruptible":
				statFields[0] = "D"
				os.WriteFile(filepath.Join(proc, "stat"), []byte(statText()), 0600)
			case "zero-start":
				statFields[19] = "0"
				os.WriteFile(filepath.Join(proc, "stat"), []byte(statText()), 0600)
			case "children":
				os.WriteFile(filepath.Join(proc, "task", "42", "children"), []byte("99 "), 0600)
			case "cgroup":
				os.WriteFile(filepath.Join(proc, "cgroup"), []byte("0::/foreign"), 0600)
			case "socket":
				os.Remove(filepath.Join(proc, "fd", "7"))
				os.Symlink("socket:[235]", filepath.Join(proc, "fd", "7"))
			case "writable-executable":
				os.Chmod(exe, 0770)
			case "different-executable":
				expected = exe + "-foreign"
			}
			if _, err := phpWakeMasterIdentity(filepath.Join(root, "proc"), pid, group, expected, 234); err == nil {
				t.Fatal("untrusted master admitted")
			}
		})
	}
	reset()
}

func TestPHPWakeConnectionIsEmptyAndRefusesReplacement(t *testing.T) {
	dir, path := wakeTrustedTestDir(t)
	socket := filepath.Join(path, "fpm.sock")
	address := fmt.Sprintf("/proc/self/fd/%d/fpm.sock", dir.Fd())
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.SetUnlinkOnClose(false)
	if err = os.Chmod(socket, 0660); err != nil {
		t.Fatal(err)
	}
	var dst unix.Stat_t
	unix.Fstat(int(dir.Fd()), &dst)
	st, err := phpWakeSocketAt(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := phpAcceptWakeSnapshot{directory: dst, socket: st}
	if err = wakePHPAcceptSocketAt(context.Background(), dir, snapshot); err != nil {
		t.Fatal(err)
	}
	listener.SetDeadline(time.Now().Add(time.Second))
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 1)
	n, err := conn.Read(b)
	conn.Close()
	if n != 0 || err != io.EOF {
		t.Fatal("wake emitted application payload", n, err)
	}
	snapshot.directory.Ino++
	if err = wakePHPAcceptSocketAt(context.Background(), dir, snapshot); err == nil {
		t.Fatal("changed directory admitted")
	}
	snapshot.directory = dst
	if err = os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	os.Chmod(socket, 0660)
	if err = wakePHPAcceptSocketAt(context.Background(), dir, snapshot); err == nil {
		t.Fatal("replacement socket admitted")
	}
	st, err = phpWakeSocketAt(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.socket = st
	for _, mode := range []os.FileMode{0666, 0644, 0670} {
		os.Chmod(socket, mode)
		if err = wakePHPAcceptSocketAt(context.Background(), dir, snapshot); err == nil {
			t.Fatal("untrusted socket mode admitted")
		}
	}
	os.Chmod(socket, 0660)
	os.Chown(socket, 65534, 65534)
	if _, err = phpWakeSocketAt(dir); err == nil {
		t.Fatal("foreign socket owner admitted")
	}
	os.Chown(socket, 0, 0)
	replacement.SetDeadline(time.Now().Add(30 * time.Millisecond))
	if conn, err = replacement.AcceptUnix(); err == nil {
		conn.Close()
		t.Fatal("refused wake still connected")
	}
}

func TestPHPWakeScanSkipsLifecycleBusyAndBreaksEvidenceOnFailure(t *testing.T) {
	called := 0
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) {
		called++
		return "", errors.New("unavailable")
	}})
	p := &phpAcceptWakePolicy{identity: "previous", first: time.Now().Add(-time.Second), lastWake: time.Now()}
	s.phpAcceptWakePolicies = map[string]*phpAcceptWakePolicy{"pool": p}
	s.mu.Lock()
	s.runPHPAcceptWakeScan(context.Background())
	s.mu.Unlock()
	if called != 0 || p.identity != "" || len(s.phpAcceptWakePolicies) != 1 {
		t.Fatal("busy lifecycle disturbed or cooldown erased")
	}
	p.identity = "previous"
	s.runPHPAcceptWakeScan(context.Background())
	if called != 1 || p.identity != "" || len(s.phpAcceptWakePolicies) != 1 {
		t.Fatal("failed observation retained evidence or erased cooldown")
	}
}
