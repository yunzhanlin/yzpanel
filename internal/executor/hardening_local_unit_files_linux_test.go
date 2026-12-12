//go:build linux

package executor

import (
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestHardeningLocalServiceTargetsExcludePanelAndSymbolicLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native root-owned systemd fixture")
	}
	root := t.TempDir()
	directory := filepath.Join(root, core.HardeningLocalServiceDirectory)
	if err := os.MkdirAll(directory, 0755); err != nil {
		t.Fatal(err)
	}
	etc, err := openTaskStartupDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer etc.Close()

	for _, leaf := range []string{"custom-app.service", "panel-executor.service", "panel.service", "panel@run.service", "not-a-service.timer"} {
		if err := os.WriteFile(filepath.Join(directory, leaf), []byte("[Service]\nExecStart=/bin/true\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("custom-app.service", filepath.Join(directory, "alternate.service")); err != nil {
		t.Fatal(err)
	}
	targets, partial := hardeningLocalServiceTargets(etc, 5)
	if partial || len(targets) != 1 || targets[0].ID != "local-unit-custom-app.service" ||
		targets[0].Path() != "/etc/systemd/system/custom-app.service" {
		t.Fatalf("unexpected local service scope: %+v, partial=%t", targets, partial)
	}
	if err := os.Chmod(filepath.Join(root, "systemd"), 0777); err != nil {
		t.Fatal(err)
	}
	if directory, err := openHardeningLocalServiceDirectory(etc); err == nil {
		directory.Close()
		t.Fatal("a writable intermediate systemd directory was accepted")
	}
	if err := os.Chmod(filepath.Join(root, "systemd"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(directory, directory+"-original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(directory+"-original", directory); err != nil {
		t.Fatal(err)
	}
	if found, err := openHardeningLocalServiceDirectory(etc); err == nil {
		if found != nil {
			found.Close()
		}
		t.Fatal("the final systemd directory symlink was accepted", err)
	}
}

func TestHardeningLocalServiceDropinsAreIndividuallyScoped(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires native root-owned systemd fixture")
	}
	root := t.TempDir()
	system := filepath.Join(root, core.HardeningLocalServiceDirectory)
	dropin := filepath.Join(system, "example.service.d")
	foreign := filepath.Join(system, "panel-executor.service.d")
	for _, dir := range []string{dropin, foreign} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "20-runtime.conf"), []byte("[Service]\nUMask=0027\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("20-runtime.conf", filepath.Join(dropin, "99-link.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("example.service.d", filepath.Join(system, "alternate.service.d")); err != nil {
		t.Fatal(err)
	}
	etc, err := openTaskStartupDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer etc.Close()
	targets, partial := hardeningLocalServiceTargets(etc, 16)
	if !partial || len(targets) != 2 ||
		targets[0].ID != "local-dropin-directory-example.service" || !targets[0].Directory ||
		targets[1].ID != "local-dropin-file-example.service~20-runtime.conf" || targets[1].Directory {
		t.Fatalf("incorrect drop-in directory and file scope: %+v, partial=%t", targets, partial)
	}
	for _, id := range []string{"local-dropin-file-example.service~../20-runtime.conf",
		"local-dropin-file-panel-executor.service~20-runtime.conf", "local-dropin-directory-panel.service"} {
		if _, valid := core.FindHardeningProtectionTarget(id); valid {
			t.Fatalf("accepted an invalid or panel-owned write protection target %q", id)
		}
	}
}
