//go:build linux

package executor

import (
	"context"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// These files are data in a private test tree. Nothing is executed, and no
// permissions on installed programs or existing managed sites are changed.
func permissionMetadataFixture(t *testing.T, root string) map[string]string {
	t.Helper()
	modes := map[string]struct {
		mode os.FileMode
		want string
	}{
		"permission-setuid.txt":   {os.ModeSetuid | 0755, "4755"},
		"permission-setgid.txt":   {os.ModeSetgid | 0750, "2750"},
		"permission-combined.txt": {os.ModeSetuid | os.ModeSetgid | 0755, "6755"},
		"permission-private.txt":  {0600, "0600"},
		"permission-sticky":       {os.ModeDir | os.ModeSticky | 0750, "1750"},
	}
	want := make(map[string]string, len(modes))
	for name, item := range modes {
		path := filepath.Join(root, name)
		if item.mode.IsDir() {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte(name+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, item.mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		actual := fmt.Sprintf("%04o", info.Sys().(*syscall.Stat_t).Mode&07777)
		if actual != item.want {
			t.Fatalf("Linux fixture %s has mode %s, want %s", name, actual, item.want)
		}
		want[name] = item.want
	}
	return want
}

func permissionMetadataSnapshot(t *testing.T, root string, names map[string]string) map[string]any {
	t.Helper()
	result := make(map[string]any, len(names))
	for name := range names {
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		var content string
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			content = string(data)
		}
		result[name] = struct {
			Device, Inode uint64
			Mode          uint32
			Content       string
		}{stat.Dev, stat.Ino, stat.Mode, content}
	}
	return result
}

func assertPermissionMetadata(t *testing.T, listing map[string]any, directoryMode string, want map[string]string) {
	t.Helper()
	if directory := listing["directory"].(core.FileEntry); directory.Mode != directoryMode {
		t.Errorf("directory mode %s, want %s", directory.Mode, directoryMode)
	}
	if directory := listing["directory"].(core.FileEntry); directory.Owner != strconv.Itoa(os.Geteuid()) {
		t.Errorf("directory owner %q, want fixture UID %d", directory.Owner, os.Geteuid())
	}
	seen := make(map[string]string)
	for _, entry := range listing["entries"].([]core.FileEntry) {
		seen[entry.Name] = entry.Mode
	}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("file metadata modes: got %v, want %v", seen, want)
	}
}

func TestDirectoryOwnerMetadataReadOnly(t *testing.T) {
	f, site := fileFixture(t)
	root := filepath.Join(site, "public")
	directory := filepath.Join(root, "owner-directory")
	if err := os.Mkdir(directory, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "owner-file.txt"), []byte("owner metadata\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// A root runner can prove the directory UID is not inferred from its child
	// or from the executor account. Non-root runs still validate the real UID.
	if os.Geteuid() == 0 {
		if err := os.Chown(directory, 12345, 12345); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	wantOwner := strconv.FormatUint(uint64(before.Sys().(*syscall.Stat_t).Uid), 10)
	for _, kind := range []string{"list", "search", "system"} {
		t.Run(kind, func(t *testing.T) {
			var listing map[string]any
			var err error
			switch kind {
			case "list":
				listing, err = f.List("owner-directory", "")
			case "search":
				listing, err = f.SearchTree(context.Background(), "owner-directory", "owner-file")
			case "system":
				listing, err = listSystemDirectory(root, "/owner-directory", "")
			}
			if err != nil {
				t.Fatal(err)
			}
			dir := listing["directory"].(core.FileEntry)
			if dir.Owner != wantOwner || dir.Name != "owner-directory" || dir.Mode != "0750" {
				t.Fatalf("directory metadata differs from opened directory: %+v", dir)
			}
			entries := listing["entries"].([]core.FileEntry)
			if len(entries) != 1 || entries[0].Owner != strconv.Itoa(os.Geteuid()) {
				t.Fatalf("child owner unexpectedly substituted for directory owner: %+v", entries)
			}
		})
	}
	after, err := os.Stat(directory)
	if err != nil {
		t.Fatalf("read-only owner metadata changed directory: %v", err)
	}
	beforeStat, afterStat := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if beforeStat.Dev != afterStat.Dev || beforeStat.Ino != afterStat.Ino || beforeStat.Mode != afterStat.Mode || beforeStat.Uid != afterStat.Uid || beforeStat.Gid != afterStat.Gid || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("read-only owner metadata changed directory identity, permissions, owner or mtime")
	}
}

func TestSystemDirectorySpecialPermissionMetadata(t *testing.T) {
	root := t.TempDir()
	want := permissionMetadataFixture(t, root)
	if err := os.Chmod(root, os.ModeSetgid|os.ModeSticky|0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "external-link")); err != nil {
		t.Fatal(err)
	}
	want["external-link"] = "0777"
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	want["pipe"] = "0600"
	before := permissionMetadataSnapshot(t, root, want)
	listing, err := listSystemDirectory(root, "/", "")
	if err != nil {
		t.Fatal(err)
	}
	assertPermissionMetadata(t, listing, "3700", want)
	for _, entry := range listing["entries"].([]core.FileEntry) {
		if entry.Name == "external-link" && entry.Kind != "link" || entry.Name == "pipe" && entry.Kind != "special" {
			t.Fatalf("unexpected kind %+v", entry)
		}
	}
	if _, err := listSystemDirectory(root, "/external-link", ""); err == nil {
		t.Fatal("followed outside symlink")
	}
	if _, err := listSystemDirectory(root, "/../", ""); err == nil {
		t.Fatal("allowed traversal")
	}
	if !reflect.DeepEqual(before, permissionMetadataSnapshot(t, root, want)) {
		t.Fatal("read-only metadata changed file identity, mode or content")
	}
}

func TestSiteFilesSpecialPermissionMetadata(t *testing.T) {
	f, site := fileFixture(t)
	root := filepath.Join(site, "public")
	want := permissionMetadataFixture(t, root)
	if err := os.Chmod(root, os.ModeSetgid|0700); err != nil {
		t.Fatal(err)
	}
	before := permissionMetadataSnapshot(t, root, want)
	listing, err := f.List(".", "")
	if err != nil {
		t.Fatal(err)
	}
	assertPermissionMetadata(t, listing, "2700", want)
	search, err := f.SearchTree(context.Background(), ".", "permission")
	if err != nil {
		t.Fatal(err)
	}
	assertPermissionMetadata(t, search, "2700", want)
	if !reflect.DeepEqual(before, permissionMetadataSnapshot(t, root, want)) {
		t.Fatal("list/search changed file identity, mode or content")
	}
}

func TestFileMetadataKeepsWritePermissionRestrictions(t *testing.T) {
	f, site := fileFixture(t)
	root := filepath.Join(site, "public")
	want := permissionMetadataFixture(t, root)
	name := "permission-setuid.txt"
	before := permissionMetadataSnapshot(t, root, want)
	for _, mode := range []string{"4755", "2755", "1755", "7777"} {
		if _, err := f.Action(core.FileAction{Action: "chmod", Path: name, Mode: mode}); err == nil || !strings.Contains(err.Error(), "不允许特殊权限位") {
			t.Fatalf("chmod %s did not retain special-bit restriction: %v", mode, err)
		}
	}
	if !reflect.DeepEqual(before, permissionMetadataSnapshot(t, root, want)) {
		t.Fatal("rejected chmod changed file identity, mode or content")
	}
	text, err := f.Text(name)
	if err != nil || text.Mode != "0755" {
		t.Fatalf("editor write metadata unexpectedly contains special bits: %+v, %v", text, err)
	}
	if _, err := f.Action(core.FileAction{Action: "save", Path: name, Content: "saved\n", ExpectedSHA256: text.SHA256}); err != nil {
		t.Fatal(err)
	}
	trash, err := f.Trash()
	if err != nil || len(trash) != 1 || trash[0].Mode != "0755" {
		t.Fatalf("revision write mode changed: %+v, %v", trash, err)
	}
	if _, err := f.Action(core.FileAction{Action: "restore", TrashID: trash[0].ID, Destination: "restored.txt"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{name, "restored.txt"} {
		info, err := os.Stat(filepath.Join(root, path))
		if err != nil || info.Sys().(*syscall.Stat_t).Mode&07777 != 0755 {
			t.Fatalf("save/revision restore created special permissions: %s, %v, %v", path, info, err)
		}
	}
	content, err := os.ReadFile(filepath.Join(root, "restored.txt"))
	if err != nil || string(content) != text.Content {
		t.Fatal("revision content changed", err)
	}
}
