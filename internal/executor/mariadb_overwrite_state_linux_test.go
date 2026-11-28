//go:build linux

package executor

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func mariaDBOverwriteFixture() mariaDBOverwriteJournal {
	m := mariaDBCredentialFixture()
	m.Database.Name = "m212_probe"
	return mariaDBOverwriteJournal{ID: strings.Repeat("d", 32), Instance: core.MariaDBInstance{ID: m.Database.InstanceID, Name: "M212 fixture", ReleaseID: "mariadb-11.4.13", Port: 13888, MemoryMB: 128, CreatedAt: core.Now()}, Database: m.Database, ManifestSHA256: mariaDBManifestDigest(m), Action: "import", Phase: "prepared", Charset: "utf8mb4", Collation: "utf8mb4_unicode_ci", Locked: map[string]bool{"localhost": false, "127.0.0.1": true}, UpdatedAt: core.Now()}
}

func privateMariaDBJournalFixture(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	backupDir, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { backupDir.Close() })
	dir, e := mariaDBOverwriteDirectoryAt(backupDir, true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dir.Close() })
	return backupDir, dir
}

func TestMariaDBOverwriteJournalBoundaries(t *testing.T) {
	for _, kind := range []string{"normal", "unknown_field", "extra_json", "oversized", "wrong_database", "bad_process", "untracked_importing", "linked", "hardlinked", "public", "directory", "unknown_phase"} {
		t.Run(kind, func(t *testing.T) {
			_, dir := privateMariaDBJournalFixture(t)
			j := mariaDBOverwriteFixture()
			raw, _ := json.Marshal(j)
			name := j.Database.ID + ".json"
			path := filepath.Join(dir.Name(), name)
			// dir.Name() is relative for an openat child. Address this test's held
			// descriptor explicitly instead of reusing a production path.
			path = filepath.Join("/proc/self/fd", strconv.FormatUint(uint64(dir.Fd()), 10), name)
			switch kind {
			case "unknown_field":
				raw = append(raw[:len(raw)-1], []byte(",\"unexpected\":true}")...)
			case "extra_json":
				raw = append(raw, []byte("\n{}")...)
			case "oversized":
				raw = []byte(strings.Repeat("x", 65537))
			case "wrong_database":
				j.Database.ID = strings.Repeat("e", 32)
				raw, _ = json.Marshal(j)
			case "bad_process":
				j.RootConnection = 123
				j.ServerProcess = "changed"
				raw, _ = json.Marshal(j)
			case "untracked_importing":
				j.Phase = "importing"
				raw, _ = json.Marshal(j)
			case "unknown_phase":
				j.Phase = "unknown"
				raw, _ = json.Marshal(j)
			}
			if kind == "directory" {
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
				switch kind {
				case "linked":
					if e := os.Rename(path, path+".original"); e != nil {
						t.Fatal(e)
					}
					if e := os.Symlink(path+".original", path); e != nil {
						t.Fatal(e)
					}
				case "hardlinked":
					if e := os.Link(path, path+".other"); e != nil {
						t.Fatal(e)
					}
				case "public":
					if e := os.Chmod(path, 0644); e != nil {
						t.Fatal(e)
					}
				}
			}
			_, f, e := readMariaDBOverwriteAt(dir, mariaDBOverwriteFixture().Database.ID)
			if f != nil {
				f.Close()
			}
			if (e == nil) != (kind == "normal") {
				t.Fatalf("boundary %s accepted=%v", kind, e == nil)
			}
		})
	}
}

func TestMariaDBOverwriteDecisionsAndGuards(t *testing.T) {
	backupDir, dir := privateMariaDBJournalFixture(t)
	j := mariaDBOverwriteFixture()
	if e := saveMariaDBOverwriteAt(dir, j, nil); e != nil {
		t.Fatal(e)
	}
	if e := requireMariaDBOverwriteClearAt(backupDir, j.Database.ID); e == nil {
		t.Fatal("pending overwrite permitted mutation")
	}
	if e := requireMariaDBOverwriteNameClearAt(backupDir, j.Database.Name); e == nil {
		t.Fatal("pending overwrite permitted same-name creation")
	}
	if e := requireMariaDBOverwriteNameClearAt(backupDir, "another_probe"); e != nil {
		t.Fatal(e)
	}
	if e := saveMariaDBOverwriteAt(dir, j, nil); e == nil {
		t.Fatal("duplicate operation accepted")
	}
	stale := j
	if e := advanceMariaDBOverwrite(dir, &j, "secured"); e != nil {
		t.Fatal(e)
	}
	if e := advanceMariaDBOverwrite(dir, &stale, "restored"); e == nil {
		t.Fatal("stale decision replaced current")
	}
	changed := j
	changed.Database.Name = "another_probe"
	changed.Phase = "restored"
	if e := saveMariaDBOverwriteAt(dir, changed, &j); e == nil {
		t.Fatal("different database replaced decision")
	}
	if e := advanceMariaDBOverwrite(dir, &j, "completed"); e == nil {
		t.Fatal("access opened without data decision")
	}
	if e := advanceMariaDBOverwrite(dir, &j, "restored"); e != nil {
		t.Fatal(e)
	}
	if e := advanceMariaDBOverwrite(dir, &j, "rolled_back"); e != nil {
		t.Fatal(e)
	}
	if e := requireMariaDBOverwriteClearAt(backupDir, j.Database.ID); e != nil {
		t.Fatal(e)
	}
	if e := requireMariaDBOverwriteNameClearAt(backupDir, j.Database.Name); e != nil {
		t.Fatal(e)
	}
	if e := advanceMariaDBOverwrite(dir, &j, "importing"); e == nil {
		t.Fatal("terminal decision replayed data")
	}
	next := mariaDBOverwriteFixture()
	next.ID = strings.Repeat("e", 32)
	if e := saveMariaDBOverwriteAt(dir, next, nil); e != nil {
		t.Fatal(e)
	}
}

func TestMariaDBOverwriteJournalSurvivesSIGKILL(t *testing.T) {
	_, dir := privateMariaDBJournalFixture(t)
	// A real child persists and syncs the public decision, then gets SIGKILL.
	// This proves process-death journal persistence, not database SQL recovery.
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(exe, "-test.run=^TestMariaDBOverwriteJournalProcessHelper$")
	cmd.Env = append(os.Environ(), "PANEL_M212_JOURNAL_HELPER="+filepath.Join("/proc", strconv.Itoa(os.Getpid()), "fd", strconv.FormatUint(uint64(dir.Fd()), 10)))
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(out).ReadString('\n')
	if e != nil || line != "persisted\n" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("child did not persist journal")
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = cmd.Wait(); e == nil {
		t.Fatal("child was not killed")
	}
	j, f, e := readMariaDBOverwriteAt(dir, mariaDBOverwriteFixture().Database.ID)
	if f != nil {
		f.Close()
	}
	if e != nil || j.Phase != "secured" || mariaDBOverwriteAction(j.Phase) != "abort" {
		t.Fatal("lost durable non-destructive decision", e)
	}
}

func TestMariaDBOverwriteJournalProcessHelper(t *testing.T) {
	path := os.Getenv("PANEL_M212_JOURNAL_HELPER")
	if path == "" {
		return
	}
	if os.Geteuid() != 0 || !strings.HasPrefix(path, "/proc/") {
		t.Fatal("helper identity invalid")
	}
	dir, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	j := mariaDBOverwriteFixture()
	if e = saveMariaDBOverwriteAt(dir, j, nil); e != nil {
		t.Fatal(e)
	}
	if e = advanceMariaDBOverwrite(dir, &j, "secured"); e != nil {
		t.Fatal(e)
	}
	_, _ = os.Stdout.WriteString("persisted\n")
	for {
		time.Sleep(time.Hour)
	}
}
