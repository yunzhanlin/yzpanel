//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestNginxPrearmedRecoveryAcceptsOnlyVerifiedUnpublishedGuard(t *testing.T) {
	for _, kind := range []string{"missing-directory", "missing-record", "record", "dangling-link", "linked-parent", "writable-parent"} {
		t.Run(kind, func(t *testing.T) {
			s := testService(t, func(context.Context, string, ...string) (string, error) {
				t.Fatal("absence check ran a command")
				return "", nil
			})
			dir := filepath.Join(s.Config.StateDir, "nginx-switches")
			id := core.ID()
			if kind != "missing-directory" {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "record":
				os.WriteFile(filepath.Join(dir, id+".json"), []byte("corrupt existing record\n"), 0600)
			case "dangling-link":
				os.Symlink("absent-target", filepath.Join(dir, id+".json"))
			case "linked-parent":
				os.Remove(dir)
				os.Symlink(t.TempDir(), dir)
			case "writable-parent":
				os.Chmod(dir, 0777)
			}
			err := verifiedNginxGuardAbsence(s, dir, id)
			want := kind == "missing-directory" || kind == "missing-record"
			if (err == nil) != want {
				t.Fatal("unknown record treated as no mutation", kind, err)
			}
		})
	}
}
