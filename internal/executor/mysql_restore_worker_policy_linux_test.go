//go:build linux

package executor

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func recoveryNamespacePolicyFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned Linux policy filesystem acceptance")
	}
	root := privateFixtureDir(t)
	path := filepath.Join(root, mysqlWholeRecoveryNamespacePolicyPath)
	if e := os.MkdirAll(filepath.Dir(path), 0o755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte(mysqlWholeRecoveryNamespacePolicy), 0o644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0o644); e != nil {
		t.Fatal(e)
	}
	if e := verifyMySQLWholeRecoveryNamespacePolicyAt(root); e != nil {
		t.Fatal("initial policy fixture is not trusted", e)
	}
	return root, path
}

func TestMySQLWholeRecoveryNamespacePolicyIsReadOnlyAndRootOwned(t *testing.T) {
	root, path := recoveryNamespacePolicyFixture(t)
	before, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	for range 3 {
		if e := verifyMySQLWholeRecoveryNamespacePolicyAt(root); e != nil {
			t.Fatal(e)
		}
	}
	after, _ := os.ReadFile(path)
	later, _ := os.Stat(path)
	if string(after) != string(before) || !info.ModTime().Equal(later.ModTime()) {
		t.Fatal("observing policy changed its bytes or modification time")
	}
}

func TestMySQLWholeRecoveryNamespacePolicyRejectsUntrustedFiles(t *testing.T) {
	for _, kind := range []string{"missing", "no", "extra", "private-mode", "group-write", "setuid", "file-link", "hardlink", "parent-link", "parent-write", "foreign-uid", "foreign-gid", "foreign-parent", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			root, path := recoveryNamespacePolicyFixture(t)
			switch kind {
			case "missing":
				os.Remove(path)
			case "no":
				os.WriteFile(path, []byte("[Service]\nRestrictNamespaces=no\n"), 0o644)
			case "extra":
				os.WriteFile(path, []byte(mysqlWholeRecoveryNamespacePolicy+"NoNewPrivileges=no\n"), 0o644)
			case "private-mode":
				os.Chmod(path, 0o600)
			case "group-write":
				os.Chmod(path, 0o664)
			case "setuid":
				os.Chmod(path, 0o644|os.ModeSetuid)
			case "file-link":
				os.Rename(path, path+".real")
				os.Symlink(path+".real", path)
			case "hardlink":
				os.Link(path, path+".other")
			case "parent-link":
				parent := filepath.Dir(path)
				os.Rename(parent, parent+".real")
				os.Symlink(parent+".real", parent)
			case "parent-write":
				os.Chmod(filepath.Dir(path), 0o777)
			case "foreign-uid":
				os.Chown(path, 65534, 0)
			case "foreign-gid":
				os.Chown(path, 0, 65534)
			case "foreign-parent":
				os.Chown(filepath.Dir(path), 65534, 0)
			case "fifo":
				os.Remove(path)
				if e := unix.Mkfifo(path, 0o644); e != nil {
					t.Fatal(e)
				}
			}
			if e := verifyMySQLWholeRecoveryNamespacePolicyAt(root); e == nil {
				t.Fatal("untrusted namespace policy accepted", kind)
			}
		})
	}
}

func TestMySQLWholeRecoveryNamespaceDropInAndKernelRestrictionBothRequired(t *testing.T) {
	j, _, c, a := wholeRecoveryControllerFixture(t)
	base := wholeRecoveryPropertiesFixture(c, a, j.Operation.Server.ID)
	for _, state := range []string{"active", "inactive", "failed"} {
		for _, field := range []string{"missing-dropin", "foreign-dropin", "replaced-dropin", "namespace-no"} {
			t.Run(state+"/"+field, func(t *testing.T) {
				p := maps.Clone(base)
				p["ActiveState"] = state
				switch field {
				case "missing-dropin":
					p["DropInPaths"] = ""
				case "foreign-dropin":
					p["DropInPaths"] += " /etc/systemd/system/service.d/foreign.conf"
				case "replaced-dropin":
					p["DropInPaths"] = strings.ReplaceAll(mysqlWholeRecoveryNamespacePolicyPath, "/etc/", "/run/")
				case "namespace-no":
					p["RestrictNamespaces"] = "no"
				}
				if _, e := mysqlWholeRecoveryViewFromProperties(p, c, a, j.Operation.Server.ID, func() (bool, error) { return true, nil }); e == nil {
					t.Fatal("untrusted active/stopped unit accepted")
				}
			})
		}
	}
}

func TestMySQLWholeRecoveryNamespaceActualInstalledPolicyReadOnly(t *testing.T) {
	if os.Getenv("PANEL_M457_NAMESPACE_ACTUAL") != "1" {
		t.Skip("explicit owned Debian12 policy component")
	}
	if e := verifyMySQLWholeRecoveryNamespacePolicyAt("/"); e != nil {
		t.Fatal(e)
	}
}
