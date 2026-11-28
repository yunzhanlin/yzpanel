//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func hardeningGuardFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("native root queue authority, no UID override")
	}
	return t.TempDir()
}

func hardeningGuardTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		s := info.Sys().(*syscall.Stat_t)
		raw, _ := json.Marshal([]any{s.Dev, s.Ino, s.Mode, s.Uid, s.Gid, s.Nlink, s.Size, s.Mtim, s.Ctim})
		out[path] = string(raw)
		if info.Mode().IsRegular() {
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			out[path] += "|" + core.Hash(string(body))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
