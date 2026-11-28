//go:build linux

package executor

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Test-only gate. The new Debian 12 clone requires an explicit invocation and
// root-private local provenance; the protected Source machine never qualifies.
func wafQAMutationHostAllowed(host string) bool {
	if host == "lima-panel-compat-ubuntu24" || host == "lima-panel-store-apps-debian13" {
		return true
	}
	if host != "lima-panel-waf559-debian12" || os.Getenv("PANEL_WAF_DISPOSABLE_QA") != "m258" {
		return false
	}
	return wafQADisposableMarkerValid("/var/lib/panel-m258-qa/disposable-host", host)
}

func wafQADisposableMarkerValid(path, host string) bool {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 || parent.Sys().(*syscall.Stat_t).Uid != 0 {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && bytes.Equal(data, []byte("m258-disposable-clone:"+host+"\n"))
}

func TestWAFDisposableMutationGatePreservesSourceBoundary(t *testing.T) {
	t.Setenv("PANEL_WAF_DISPOSABLE_QA", "m258")
	for _, host := range []string{"production", "lima-panel-fresh-final-debian12", "lima-panel-waf559-debian12-extra"} {
		if wafQAMutationHostAllowed(host) {
			t.Fatalf("protected/unknown host accepted: %s", host)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "disposable-host")
	host := "lima-panel-waf559-debian12"
	if wafQADisposableMarkerValid(path, host) {
		t.Fatal("missing marker accepted")
	}
	if err := os.WriteFile(path, []byte("m258-disposable-clone:"+host+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 && !wafQADisposableMarkerValid(path, host) {
		t.Fatal("root-private provenance rejected")
	}
	if wafQADisposableMarkerValid(path, "foreign") {
		t.Fatal("foreign provenance accepted")
	}
	linked := filepath.Join(dir, "linked")
	if err := os.Link(path, linked); err != nil {
		t.Fatal(err)
	}
	if wafQADisposableMarkerValid(path, host) {
		t.Fatal("hard-linked marker accepted")
	}
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, linked); err != nil {
		t.Fatal(err)
	}
	if wafQADisposableMarkerValid(linked, host) {
		t.Fatal("symlink marker accepted")
	}
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if wafQADisposableMarkerValid(path, host) {
		t.Fatal("public marker accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if wafQADisposableMarkerValid(path, host) {
		t.Fatal("public parent accepted")
	}
}
