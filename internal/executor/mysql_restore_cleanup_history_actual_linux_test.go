//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Explicit owned acceptance-machine observer, never enabled by normal tests.
// The harness additionally mounts every production root read-only. No SQL,
// original recovery producer or cleanup worker is started by this check.
func TestMySQLWholeRetiredHistoryActualOriginalReadOnly(t *testing.T) {
	if os.Getenv("PANEL_M453_VERIFY_ORIGINAL_HISTORY") != "1" {
		t.Skip("owned original Linux records only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root-owned original records required")
	}
	fs := managedMySQLMaintenanceFS()
	for _, id := range []string{"65c50f8065bb19baa7ef3675bfecc83b", "cb67d4acf00330e554b4f57c8da30d22", "c87a4fe444203f33da6dbe445037dded", "0d6e43fa7bb4627cc940a5279408a7e6"} {
		t.Run(id, func(t *testing.T) {
			snapshot := func() map[string]string {
				out := map[string]string{}
				for _, base := range []string{fs.Jobs, fs.Overwrites, fs.Guards} {
					entries, e := os.ReadDir(base)
					if e != nil {
						t.Fatal(e)
					}
					for _, entry := range entries {
						if !strings.HasPrefix(entry.Name(), id+".") || !strings.HasSuffix(entry.Name(), ".json") {
							continue
						}
						p := filepath.Join(base, entry.Name())
						s, e := os.Lstat(p)
						if e != nil || !s.Mode().IsRegular() || s.Size() > 2<<20 {
							t.Fatal("unsafe original record", p, e)
						}
						b, e := os.ReadFile(p)
						if e != nil {
							t.Fatal(e)
						}
						h := sha256.Sum256(b)
						out[p] = hex.EncodeToString(h[:])
					}
				}
				if len(out) < 5 {
					t.Fatal("incomplete original proof inventory")
				}
				return out
			}
			before := snapshot()
			var job mysqlJob
			if e := mysqlMaintenancePrivateJSON(fs.Jobs, id+".json", 2<<20, &job); e != nil {
				t.Fatal(e)
			}
			if id == "65c50f8065bb19baa7ef3675bfecc83b" || id == "cb67d4acf00330e554b4f57c8da30d22" {
				if _, e := readMySQLMaintenancePendingAuthorityAt(fs, job.Operation, job); e == nil || !strings.Contains(e.Error(), "原数据决定对应的数据库修订变化") {
					t.Fatal("original failure not reproduced", e)
				}
			}
			result, closed, e := observeMySQLWholeRestoreRetiredHistoryAt(t.Context(), fs, job.Operation, job)
			if e != nil || !closed || result.DatabaseStatus != "ready" || result.RestoreCleanup.State != "completed" {
				t.Fatal("original history not safely observed", result, closed, e)
			}
			if e = finishMySQLWholeRestoreJobAt(t.Context(), fs, job.Operation, nil, func(context.Context) (core.DatabaseResult, error) {
				t.Fatal("readonly observer attempted live closure")
				return core.DatabaseResult{}, nil
			}); e != nil {
				t.Fatal(e)
			}
			view, e := observeMySQLRestoreCleanupResultAt(t.Context(), fs, job.Operation)
			if e != nil || view.DatabaseStatus != "ready" {
				t.Fatal(view, e)
			}
			after := snapshot()
			if len(after) != len(before) {
				t.Fatal("history inventory changed")
			}
			for n, h := range before {
				if after[n] != h {
					t.Fatal("original bytes changed", n)
				}
			}
			t.Logf("original %s: ready from immutable retirement, %d private records unchanged", id, len(before))
		})
	}
}
