//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalApacheRestoreApacheRuntimePreflightReadOnly(t *testing.T) {
	for _, fault := range []string{"valid", "missing-manifest", "wrong-release", "missing-cli", "no-execute", "linked-prefix"} {
		t.Run(fault, func(t *testing.T) {
			s, in, model, _ := normalApacheRestoreFixture(t, "peer", false)
			r, _ := runtimecatalog.Find(in.ArchiveRestore.ApacheReleaseID)
			prefix := filepath.Join(s.Config.SystemRoot, r.Prefix())
			switch fault {
			case "missing-manifest":
				if err := os.Remove(filepath.Join(prefix, ".panel-runtime.json")); err != nil {
					t.Fatal(err)
				}
			case "wrong-release":
				data, _ := json.Marshal(RuntimeManifest{Release: runtimecatalog.PHP[0], Architecture: "amd64"})
				if err := os.WriteFile(filepath.Join(prefix, ".panel-runtime.json"), data, 0644); err != nil {
					t.Fatal(err)
				}
			case "missing-cli":
				if err := os.Remove(filepath.Join(s.Config.SystemRoot, r.CLI())); err != nil {
					t.Fatal(err)
				}
			case "no-execute":
				if err := os.Chmod(filepath.Join(s.Config.SystemRoot, r.CLI()), 0644); err != nil {
					t.Fatal(err)
				}
			case "linked-prefix":
				if err := os.Rename(prefix, prefix+"-moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(prefix+"-moved", prefix); err != nil {
					t.Fatal(err)
				}
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			calls := len(model.calls)
			err := s.archiveRestoreApacheRuntimeFiles(in.Site, in.ArchiveRestore.ApacheReleaseID)
			if (fault == "valid") != (err == nil) {
				t.Fatal("runtime preflight disagrees", err)
			}
			if len(model.calls) != calls || !reflect.DeepEqual(before, archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))) {
				t.Fatal("read-only runtime preflight executed or changed files")
			}
			if fault != "valid" {
				if _, err = s.prepareSiteArchiveRestore(context.Background(), in); err == nil {
					t.Fatal("restore prepared with invalid original Apache runtime")
				}
				if exists(filepath.Join(s.Config.SitesDir, in.Site.ID)) {
					t.Fatal("rejected runtime opened archived target")
				}
			}
		})
	}
}
