//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionStartupRetirementOpensOwnDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private production journal permissions require root")
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	g := intrusionBackendGuard{ID: core.ID(), Attempt: core.ID()}
	initial, err := intrusionStartupRetirementRoot(root, g, true)
	if err != nil {
		t.Fatal(err)
	}
	first, err := initial.Stat(".")
	initial.Close()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := intrusionStartupRetirementRoot(root, g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	again, err := reopened.Stat(".")
	if err != nil || !os.SameFile(first, again) {
		t.Fatal("original retreat directory was not reopened", err)
	}
}

func TestIntrusionStartupRetirementResumesExactOriginalTrees(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private production journal permissions require root")
	}
	for _, scenario := range []string{"resume", "different-bytes", "duplicate-name", "missing-tree", "out-of-order"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			key := core.ID() + "-" + core.ID()
			image := intrusionStartupArchive{ID: key[:32], Attempt: key[33:], Control: core.ID(), Files: map[string][]byte{}}
			for _, tree := range intrusionStartupArchiveRoots {
				dir := filepath.Join(base, tree, key)
				if tree != intrusionStartupFileDirectory {
					dir = filepath.Join(dir, image.Control)
				}
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "record.json"), []byte(tree), 0600); err != nil {
					t.Fatal(err)
				}
			}
			vault := filepath.Join(base, "retired")
			if err := os.Mkdir(vault, 0700); err != nil {
				t.Fatal(err)
			}
			open := func(name string) *os.Root {
				r, err := os.OpenRoot(name)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { r.Close() })
				return r
			}
			active, retired := open(base), open(vault)
			if err := image.capture(ctx, active); err != nil {
				t.Fatal(err)
			}
			stop := errors.New("interrupted after first rename, before its directory sync")
			err := moveIntrusionStartupLedgers(ctx, active, retired, image, func(context.Context) error {
				if _, err := retired.Lstat(intrusionStartupFileDirectory); err == nil {
					return stop
				}
				return nil
			})
			if !errors.Is(err, stop) {
				t.Fatal("first move was not interrupted", err)
			}
			active.Close()
			retired.Close()
			active, retired = open(base), open(vault)
			if _, n, err := intrusionStartupRetirementLocations(active, retired); err != nil || n != 1 {
				t.Fatal("fresh handles did not find exactly one move", n, err)
			}
			switch scenario {
			case "different-bytes":
				err = os.WriteFile(filepath.Join(vault, intrusionStartupFileDirectory, key, "record.json"), []byte("changed"), 0600)
			case "duplicate-name":
				err = os.Mkdir(filepath.Join(base, intrusionStartupFileDirectory), 0700)
			case "missing-tree":
				err = os.Rename(filepath.Join(base, intrusionStartupProtectionDirectory), filepath.Join(base, "detached"))
			case "out-of-order":
				err = os.Rename(filepath.Join(base, intrusionStartupGateDirectory), filepath.Join(vault, intrusionStartupGateDirectory))
			default:
				err = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			check := func(context.Context) error { return nil }
			err = moveIntrusionStartupLedgers(ctx, active, retired, image, check)
			if scenario != "resume" {
				if err == nil {
					t.Fatal("unsafe retirement resumed")
				}
				if _, err = retired.Lstat(intrusionStartupProtectionDirectory); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unsafe retirement moved a second tree", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			roots, n, err := intrusionStartupRetirementLocations(active, retired)
			if err != nil || n != 3 || matchIntrusionStartupRetirement(ctx, image, roots, n) != nil {
				t.Fatal("complete retirement lost original records", n, err)
			}
			before, err := retired.Lstat(intrusionStartupFileDirectory)
			if err != nil {
				t.Fatal(err)
			}
			if err = moveIntrusionStartupLedgers(ctx, active, retired, image, check); err != nil {
				t.Fatal(err)
			}
			after, err := retired.Lstat(intrusionStartupFileDirectory)
			if err != nil || !intrusionCleanupRecordSame(before, after) {
				t.Fatal("retry changed already retired tree", err)
			}
		})
	}
}
