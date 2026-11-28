//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func systemCreationSources(t *testing.T) ([]systemSource, string) {
	t.Helper()
	base := t.TempDir()
	sources := []systemSource{}
	for i, name := range []string{"var/lib/panel/panel.db", "var/lib/panel/credential-key", "etc/panel/config.json"} {
		p := filepath.Join(base, string(rune('a'+i)))
		if err := os.WriteFile(p, []byte("private metadata "+name), 0600); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, systemSource{name, p})
	}
	return sources, base
}

func TestSystemBackupCreationProducesRestorableArchive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root metadata producer")
	}
	for _, kind := range []string{"valid", "nginx_main", "nginx_other_file", "duplicate", "missing_key", "outside_scope", "noncanonical", "file_directory_conflict", "bad_key_mode", "bad_DB_mode", "file_symlink", "ancestor_symlink", "hardlink", "FIFO", "foreign_owner", "group_writable", "oversized_source", "too_many_files", "invalid_schema"} {
		t.Run(kind, func(t *testing.T) {
			sources, base := systemCreationSources(t)
			schema := 51
			switch kind {
			case "nginx_main":
				sources[2].archive = "etc/nginx/nginx.conf"
			case "nginx_other_file":
				sources[2].archive = "etc/nginx/private.key"
			case "duplicate":
				sources = append(sources, sources[2])
			case "missing_key":
				sources = append(sources[:1], sources[2:]...)
			case "outside_scope":
				sources[2].archive = "etc/shadow"
			case "noncanonical":
				sources[2].archive = "etc/panel/./config.json"
			case "file_directory_conflict":
				s := sources[2]
				s.archive += "/child"
				sources = append(sources, s)
			case "bad_key_mode":
				if err := os.Chmod(sources[1].path, 0644); err != nil {
					t.Fatal(err)
				}
			case "bad_DB_mode":
				if err := os.Chmod(sources[0].path, 0644); err != nil {
					t.Fatal(err)
				}
			case "file_symlink":
				p := filepath.Join(base, "linked")
				if err := os.Symlink(sources[2].path, p); err != nil {
					t.Fatal(err)
				}
				sources[2].path = p
			case "ancestor_symlink":
				p := filepath.Join(base, "linked-dir")
				if err := os.Symlink(base, p); err != nil {
					t.Fatal(err)
				}
				sources[2].path = filepath.Join(p, filepath.Base(sources[2].path))
			case "hardlink":
				p := filepath.Join(base, "hard")
				if err := os.Link(sources[2].path, p); err != nil {
					t.Fatal(err)
				}
			case "FIFO":
				p := filepath.Join(base, "fifo")
				if err := unix.Mkfifo(p, 0600); err != nil {
					t.Fatal(err)
				}
				sources[2].path = p
			case "foreign_owner":
				if err := os.Chown(sources[2].path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "group_writable":
				if err := os.Chmod(sources[2].path, 0660); err != nil {
					t.Fatal(err)
				}
			case "oversized_source":
				if err := os.Truncate(sources[2].path, 64*1024*1024+1); err != nil {
					t.Fatal(err)
				}
			case "too_many_files":
				sources = make([]systemSource, systemRestoreEntryMax+1)
			case "invalid_schema":
				schema = 0
			}
			plain, m, err := makeSystemArchive(sources, schema)
			if kind != "valid" && kind != "nginx_main" {
				if err == nil || plain != nil {
					t.Fatal("unrestorable or unsafe source archive created")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cipher, err := encryptSystemBundle(plain, restoreTestPass)
			if err != nil {
				t.Fatal(err)
			}
			v, err := verifySystemBundle(cipher, restoreTestPass)
			if err != nil || len(v.files) != 4 || len(m.Entries) != 3 {
				t.Fatalf("creator/restore boundary disagrees: %v", err)
			}
		})
	}
}

func TestSystemBackupSourcePinsAndRejectsConcurrentChanges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root metadata producer")
	}
	for _, kind := range []string{"stable", "grow", "shrink", "same_size_rewrite", "changed_mode", "new_hardlink", "renamed_leaf_with_symlink_replacement", "budget_too_small"} {
		t.Run(kind, func(t *testing.T) {
			sources, base := systemCreationSources(t)
			source := sources[2]
			f, before, err := openSystemArchiveSource(source)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			budget := int64(systemRestorePlainMax)
			switch kind {
			case "grow":
				extra, err := os.OpenFile(source.path, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = extra.WriteString("growing beyond checked size"); err != nil {
					t.Fatal(err)
				}
				extra.Close()
			case "shrink":
				if err := os.Truncate(source.path, 1); err != nil {
					t.Fatal(err)
				}
			case "same_size_rewrite":
				if err := os.WriteFile(source.path, bytes.Repeat([]byte{'x'}, int(before.Size())), 0600); err != nil {
					t.Fatal(err)
				}
				// This VM can report the same inode timestamp for multiple writes
				// in one clock tick. Make the observed mtime change explicit; inode
				// timestamps alone cannot prove whole-machine consistency.
				stamp := unix.Timespec{Sec: before.ModTime().Unix() + 1, Nsec: int64(before.ModTime().Nanosecond())}
				if err := unix.UtimesNanoAt(unix.AT_FDCWD, source.path, []unix.Timespec{stamp, stamp}, 0); err != nil {
					t.Fatal(err)
				}
			case "changed_mode":
				if err := os.Chmod(source.path, 0644); err != nil {
					t.Fatal(err)
				}
			case "new_hardlink":
				if err := os.Link(source.path, filepath.Join(base, "new-hardlink")); err != nil {
					t.Fatal(err)
				}
			case "renamed_leaf_with_symlink_replacement":
				if err := os.Rename(source.path, filepath.Join(base, "original-inode")); err != nil {
					t.Fatal(err)
				}
				outside := filepath.Join(base, "outside-secret")
				if err := os.WriteFile(outside, []byte("NEVER ARCHIVE THIS OUTSIDE SECRET"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, source.path); err != nil {
					t.Fatal(err)
				}
			case "budget_too_small":
				budget = before.Size() - 1
			}
			data, err := readOpenedSystemArchiveSource(f, before, budget)
			if kind == "stable" {
				if err != nil || string(data) != "private metadata "+source.archive {
					t.Fatalf("stable source failed: %v", err)
				}
			} else if kind == "renamed_leaf_with_symlink_replacement" {
				if err == nil && string(data) != "private metadata "+source.archive {
					t.Fatal("renamed original descriptor did not retain original contents")
				}
				if err != nil && data != nil {
					t.Fatal("rejected change returned partial data")
				}
			} else if err == nil || data != nil {
				t.Fatal("changed or unbounded source was archived")
			}
			if strings.Contains(string(data), "OUTSIDE SECRET") {
				t.Fatal("replacement symlink source leaked")
			}
		})
	}
}
