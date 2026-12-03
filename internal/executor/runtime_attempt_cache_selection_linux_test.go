//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIntegratedRuntimeAttemptCachePreservesOriginalNamespaces(t *testing.T) {
	const job = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const attempt = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, scenario := range []string{"new", "current", "legacy", "ambiguous", "linked-cache", "linked-job", "linked-attempts", "linked-original", "not-directory"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			current := filepath.Join(root, "current")
			legacy := filepath.Join(root, "legacy")
			path := func(cache string) string { return filepath.Join(cache, job, "attempts", attempt) }
			create := func(cache string) {
				t.Helper()
				if err := os.MkdirAll(path(cache), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path(cache), "original"), []byte("retained original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			want := current
			bad := false
			switch scenario {
			case "current":
				create(current)
			case "legacy":
				create(legacy)
				want = legacy
			case "ambiguous":
				create(current)
				create(legacy)
				bad = true
			case "linked-cache", "linked-job", "linked-attempts", "linked-original":
				target := filepath.Join(root, "external")
				if err := os.Mkdir(target, 0755); err != nil {
					t.Fatal(err)
				}
				component := current
				if scenario == "linked-job" {
					component = filepath.Join(current, job)
				}
				if scenario == "linked-attempts" {
					component = filepath.Join(current, job, "attempts")
				}
				if scenario == "linked-original" {
					component = path(current)
				}
				if err := os.MkdirAll(filepath.Dir(component), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, component); err != nil {
					t.Fatal(err)
				}
				bad = true
			case "not-directory":
				if err := os.WriteFile(current, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
				bad = true
			}
			before := map[string]string{}
			filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.Type().IsRegular() {
					raw, e := os.ReadFile(p)
					if e != nil {
						return e
					}
					before[p] = string(raw)
				}
				return nil
			})
			selected, err := selectRuntimeAttemptCache(current, legacy, job, attempt)
			if bad {
				if err == nil {
					t.Fatal("unsafe original was adopted", selected)
				}
			} else if err != nil || selected != want {
				t.Fatal(selected, err, "want", want)
			}
			for p, want := range before {
				raw, e := os.ReadFile(p)
				if e != nil || string(raw) != want {
					t.Fatal("original changed", p, e)
				}
			}
			if scenario == "new" {
				if _, e := os.Lstat(current); !os.IsNotExist(e) {
					t.Fatal("path inspection created new work", e)
				}
			}
		})
	}
	for _, pair := range [][2]string{{"../foreign", attempt}, {job, strings.Repeat("b", 31)}, {job, ""}} {
		if _, e := selectRuntimeAttemptCache(t.TempDir(), t.TempDir(), pair[0], pair[1]); e == nil {
			t.Fatal("invalid identity accepted")
		}
	}
}
