//go:build linux

package executor

import (
	"context"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestFileManagerContainedRelativeLinksRefused(t *testing.T) {
	for _, operation := range []string{"read", "ancestor-read", "list", "directory-size", "chmod-file", "chmod-directory", "upload", "mkdir"} {
		t.Run(operation, func(t *testing.T) {
			f, site := fileFixture(t)
			base := filepath.Join(site, "public")
			if err := os.Mkdir(filepath.Join(base, "real"), 0755); err != nil {
				t.Fatal(err)
			}
			// Establish the fixture mode explicitly; a private runner's umask
			// must not look like a mode change caused by the operation below.
			if err := os.Chmod(filepath.Join(base, "real"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, "real/keep.txt"), []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real/keep.txt", filepath.Join(base, "file-link")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real", filepath.Join(base, "directory-link")); err != nil {
				t.Fatal(err)
			}
			var err error
			switch operation {
			case "read":
				_, err = f.Text("file-link")
			case "ancestor-read":
				_, err = f.Text("directory-link/keep.txt")
			case "list":
				_, err = f.List("directory-link", "")
			case "directory-size":
				_, err = f.DirectorySize(context.Background(), "directory-link")
			case "chmod-file":
				_, err = f.Action(core.FileAction{Action: "chmod", Path: "file-link", Mode: "777"})
			case "chmod-directory":
				_, err = f.Action(core.FileAction{Action: "chmod", Path: "directory-link", Mode: "777"})
			case "upload":
				_, err = f.Upload("directory-link/new.txt", "", strings.NewReader("new"), 3)
			case "mkdir":
				_, err = f.Action(core.FileAction{Action: "mkdir", Path: "directory-link/new-directory"})
			}
			if err == nil {
				t.Errorf("%s followed a relative link inside the managed tree", operation)
			}
			for path, mode := range map[string]os.FileMode{"real": 0755, "real/keep.txt": 0600} {
				st, err := os.Stat(filepath.Join(base, path))
				if err != nil || st.Mode().Perm() != mode {
					t.Errorf("linked target permissions changed: %s", path)
				}
			}
			if _, err := os.Stat(filepath.Join(base, "real/new.txt")); !os.IsNotExist(err) {
				t.Error("upload published through a directory link")
			}
			if _, err := os.Stat(filepath.Join(base, "real/new-directory")); !os.IsNotExist(err) {
				t.Error("mkdir created a directory through a link before refusing it")
			}
		})
	}
}

func TestRootPathDescriptorBoundaries(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "real/nested"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "real/nested/keep"), []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	for name, target := range map[string]string{"alias": "real", "file-link": "real/nested/keep"} {
		if err := os.Symlink(target, filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"", "..", "../keep", "/keep", "./real/nested/keep", "real//nested/keep", "real/../keep", "real/./nested/keep", "file-link", "alias/nested/keep"} {
		if file, err := openRootPathNoLinks(root, path, os.O_RDONLY, 0); err == nil {
			file.Close()
			t.Errorf("invalid or linked path accepted: %q", path)
		}
	}
	dir, err := openRootPathNoLinks(root, ".", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal("root directory read", err)
	}
	dir.Close()
	if file, err := openRootPathNoLinks(root, "real/nested/keep", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
		file.Close()
		t.Fatal("exclusive create overwrote original")
	}
	file, err := openRootPathNoLinks(root, "real/nested/new", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("normal nested create", err)
	}
	file.Close()
	st, err := os.Stat(filepath.Join(base, "real/nested/new"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private creation mode changed", err)
	}
	if err := mkdirRootPathNoLinks(root, "real/nested/new-directory", 0755); err != nil {
		t.Fatal("normal nested mkdir", err)
	}
	file, err = openRootPathNoLinks(root, "real/nested/keep", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal("normal nested read", err)
	}
	defer file.Close()
	// Parent handles and the Root may close without invalidating the returned file.
	root.Close()
	got, err := io.ReadAll(file)
	if err != nil || string(got) != "unchanged" {
		t.Fatal("opened descriptor did not retain original bytes", err)
	}
}

func TestSQLImportContainedRelativeLinksRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private import ownership requires isolated Linux root")
	}
	for _, kind := range []string{"sql", "metadata", "lock"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			body := "SELECT 1;\n"
			v := core.DatabaseImport{ID: core.ID(), ServerID: core.ID(), Name: "notes", Bytes: int64(len(body))}
			staged, err := stageSQLImport(context.Background(), base, v, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			name := map[string]string{"sql": v.ID + ".sql", "metadata": v.ID + ".json", "lock": "upload.lock"}[kind]
			if err = os.Rename(filepath.Join(base, name), filepath.Join(base, name+".original")); err != nil {
				t.Fatal(err)
			}
			if err = os.Symlink(name+".original", filepath.Join(base, name)); err != nil {
				t.Fatal(err)
			}
			if kind == "lock" {
				v.ID = core.ID()
				_, err = stageSQLImport(context.Background(), base, v, strings.NewReader(body))
			} else {
				var file *os.File
				file, err = openSQLImport(context.Background(), base, staged)
				if file != nil {
					file.Close()
				}
			}
			if err == nil {
				t.Fatalf("import %s accepted a contained relative link", kind)
			}
		})
	}
}

func TestRootPathDirectoryInfoBoundToDescriptor(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "real"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "real/keep"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	dir, err := openRootPathNoLinks(root, "real", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := os.Rename(filepath.Join(base, "real"), filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "real"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "real/keep"), []byte("replacement"), 0777); err != nil {
		t.Fatal(err)
	}
	entries, err := dir.ReadDir(2)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "keep" {
		t.Fatal("directory entries no longer refer to opened directory", err)
	}
	st, err := entries[0].Info()
	if err != nil || st.Size() != 3 || st.Mode().Perm() != 0600 {
		t.Fatal("entry metadata followed replacement directory", err)
	}
}
