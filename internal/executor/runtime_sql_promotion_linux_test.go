//go:build linux

package executor

import (
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimePromotionBoundUsesExactCatalog(t *testing.T) {
	for _, r := range runtimecatalog.MySQL() {
		if n, err := runtimePromotionFileLimit(r); err != nil || n != 1<<30 {
			t.Fatal(r.ID, n, err)
		}
		changed := r
		changed.URL += "?unreviewed=1"
		if _, err := runtimePromotionFileLimit(changed); err == nil {
			t.Fatal("unreviewed SQL release acquired a larger copy bound")
		}
	}
	for _, id := range []string{"nginx-1.31.8", "php-8.2.33", "redis-8.2.10"} {
		r, ok := runtimecatalog.Find(id)
		if !ok {
			t.Fatal(id)
		}
		if n, err := runtimePromotionFileLimit(r); err != nil || n != 256<<20 {
			t.Fatal("generic compiler output bound changed", id, n, err)
		}
	}
	if _, err := runtimePromotionFileLimit(runtimecatalog.Release{ID: "unreviewed", Family: "mysql"}); err == nil {
		t.Fatal("unknown SQL release accepted")
	}
}

func TestRuntimePromotionRejectsOversizedFilesBeforeCopy(t *testing.T) {
	r, ok := runtimecatalog.Find("mysql-8.0.46")
	if !ok {
		t.Fatal("MySQL catalog missing")
	}
	for _, c := range []struct {
		name string
		size int64
		sql  bool
	}{{"generic", 256<<20 + 1, false}, {"SQL", 1<<30 + 1, true}} {
		t.Run(c.name, func(t *testing.T) {
			src := t.TempDir()
			f, err := os.Create(filepath.Join(src, "large"))
			if err != nil {
				t.Fatal(err)
			}
			if err = f.Truncate(c.size); err != nil {
				t.Fatal(err)
			}
			f.Close()
			dst := filepath.Join(t.TempDir(), "new")
			if c.sql {
				err = copyRuntimeBuildTree(r, src, dst)
			} else {
				err = copyBuildTree(src, dst)
			}
			if err == nil {
				t.Fatal("oversized output accepted")
			}
			if _, err = os.Lstat(filepath.Join(dst, "large")); !os.IsNotExist(err) {
				t.Fatal("oversized output was partially copied", err)
			}
		})
	}
}

func TestRuntimeSQLPromotionRetainsLinkAndExclusiveWriteBoundaries(t *testing.T) {
	r, _ := runtimecatalog.Find("mysql-8.4.11")
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "mysql"), []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "new")
	if err := copyRuntimeBuildTree(r, src, dst); err != nil {
		t.Fatal(err)
	}
	if err := copyRuntimeBuildTree(r, src, dst); err == nil {
		t.Fatal("existing publication was overwritten")
	}
	if b, err := os.ReadFile(filepath.Join(dst, "mysql")); err != nil || string(b) != "original" {
		t.Fatal("original destination changed", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := copyRuntimeBuildTree(r, src, filepath.Join(t.TempDir(), "rejected")); err == nil {
		t.Fatal("SQL publication admitted an external link")
	}
}
