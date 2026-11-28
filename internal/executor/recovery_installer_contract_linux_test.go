//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryWorkerAcceptsOnlyOwnedInstallerBarrier(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root installer barrier contract fixture")
	}
	for _, kind := range []string{"exact", "changed", "extra", "runtime", "symlink", "pending-writing", "pending-environment", "pending-update", "pending-first"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "etc/systemd/system/panel.service.d")
			if e := os.MkdirAll(dir, 0755); e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(dir, "00-yunzhan-installer.conf")
			if e := os.WriteFile(p, []byte(recoveryInstallerCoreDropIn), 0644); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "changed":
				os.WriteFile(p, []byte(recoveryInstallerCoreDropIn+"ExecStart=/foreign\n"), 0644)
			case "extra":
				os.WriteFile(filepath.Join(dir, "override.conf"), []byte("[Service]\n"), 0644)
			case "runtime":
				r := filepath.Join(root, "run/systemd/system/panel.service.d")
				os.MkdirAll(r, 0755)
				os.WriteFile(filepath.Join(r, "override.conf"), []byte("[Service]\n"), 0644)
			case "symlink":
				original := filepath.Join(root, "retained-installer.conf")
				if e := os.Rename(p, original); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(original, p); e != nil {
					t.Fatal(e)
				}
			case "pending-writing", "pending-environment", "pending-update", "pending-first":
				n := map[string]string{"pending-writing": "writing", "pending-environment": "core-staging.env", "pending-update": "website.json", "pending-first": "first.json"}[kind]
				parent := filepath.Join(root, "var/lib/panel-installer")
				os.MkdirAll(parent, 0700)
				os.WriteFile(filepath.Join(parent, n), []byte("unfinished"), 0600)
			}
			want, e := verifyRecoveryInstallerContract(root, "panel.service")
			if kind == "exact" {
				if e != nil || want != "/etc/systemd/system/panel.service.d/00-yunzhan-installer.conf" {
					t.Fatal(want, e)
				}
			} else if e == nil {
				t.Fatal("foreign or unfinished installer contract accepted")
			}
		})
	}
}
