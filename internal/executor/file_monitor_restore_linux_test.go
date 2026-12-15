//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"local/panel/internal/appcatalog"
	"local/panel/internal/core"
)

func TestFileMonitorRestoreActualFilesAndGuardedReceipts(t *testing.T) {
	svc, site, other := appReliabilityFixture(t)
	handler := http.NewServeMux()
	svc.appModuleRoutes(handler)
	const app = "file-monitor"
	installed := filepath.Join(svc.moduleDir(app), "installed.json")
	setVersion := func(version string) {
		t.Helper()
		if err := moduleWrite(installed, map[string]any{"id": app, "version": version, "settings": map[string]any{}, "installed_at": core.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	request := func(action, name, token string, want int) core.FileMonitorRestoreReport {
		t.Helper()
		body, _ := json.Marshal(core.FileMonitorRestoreInput{SiteID: site, Path: name, ExpectedSHA: token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/app-modules/file-monitor/"+action, bytes.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d: %s", action, name, w.Code, want, w.Body)
		}
		var result core.FileMonitorRestoreReport
		if want == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	root := filepath.Join(svc.Config.SitesDir, site, "public")
	if err := os.Mkdir(filepath.Join(root, "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"keep.txt", "missing.txt", "nested/file.txt"} {
		fixtureWrite(t, svc, site, file, "signed-"+file)
	}
	// Keep the signed baseline distinct from the 0600 mode tested below, even under umask 077.
	if err := os.Chmod(filepath.Join(root, "keep.txt"), 0644); err != nil {
		t.Fatal(err)
	}
	fixtureWrite(t, svc, other, "keep.txt", "separate-website")
	realtimeBaseline(t, svc, app, site, false, nil)
	baselinePath := filepath.Join(svc.moduleDir(app), "baselines", site, "baseline.json")
	policyPath := svc.integrityControlPath(app, site)
	read := func(path string) []byte {
		t.Helper()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	baseline, policy := read(baselinePath), read(policyPath)
	setVersion(appcatalog.FileMonitorPolicyPageVersion)
	request("restore-preview", "keep.txt", "", http.StatusConflict)
	setVersion(appcatalog.FileMonitorRestoreVersion)
	fixtureWrite(t, svc, site, "keep.txt", "current-before-preview")
	before := request("restore-preview", "keep.txt", "", http.StatusOK)
	if before.State != "ready" || before.Current == nil || before.Current.SHA != core.Hash("current-before-preview") ||
		before.Baseline.SHA != core.Hash("signed-keep.txt") || fixtureRead(t, svc, site, "keep.txt") != "current-before-preview" {
		t.Fatalf("preview changed bytes or used the wrong backup: %+v", before)
	}
	fixtureWrite(t, svc, site, "keep.txt", "new-unsaved-content")
	request("restore-file", "keep.txt", before.ExpectedSHA, http.StatusConflict)
	if fixtureRead(t, svc, site, "keep.txt") != "new-unsaved-content" {
		t.Fatal("restore used stale preview")
	}
	fresh := request("restore-preview", "keep.txt", "", http.StatusOK)
	restored := request("restore-file", "keep.txt", fresh.ExpectedSHA, http.StatusOK)
	if restored.State != "restored" || restored.PreviousSHA != core.Hash("new-unsaved-content") ||
		fixtureRead(t, svc, site, "keep.txt") != "signed-keep.txt" {
		t.Fatalf("restore did not set the verified bytes: %+v", restored)
	}
	stash := filepath.Join(filepath.Dir(baselinePath), "blobs", restored.PreviousSHA)
	if string(read(stash)) != "new-unsaved-content" {
		t.Fatal("original bytes were not retained privately")
	}
	request("restore-file", "keep.txt", fresh.ExpectedSHA, http.StatusConflict)
	if match := request("restore-preview", "keep.txt", "", http.StatusOK); match.State != "matches" {
		t.Fatal("follow-up preview did not verify restored bytes")
	}

	if err := os.Chmod(filepath.Join(root, "keep.txt"), 0600); err != nil {
		t.Fatal(err)
	}
	modeOnly := request("restore-preview", "keep.txt", "", http.StatusOK)
	if modeOnly.State != "ready" || modeOnly.Current.SHA != modeOnly.Baseline.SHA || modeOnly.Current.Mode == modeOnly.Baseline.Mode {
		t.Fatal("ordinary permission differences were not observed")
	}
	request("restore-file", "keep.txt", modeOnly.ExpectedSHA, http.StatusOK)
	if match := request("restore-preview", "keep.txt", "", http.StatusOK); match.State != "matches" {
		t.Fatal("baseline mode was not restored")
	}

	// 1.4.5 has no authenticated checkpoint, so upgrading cannot guess one
	// by searching root's content-addressed backup directory.
	request("undo-preview", "keep.txt", "", http.StatusConflict)
	setVersion(appcatalog.FileMonitorUndoVersion)
	request("undo-preview", "keep.txt", "", http.StatusConflict)
	originalPath := filepath.Join(root, "keep.txt")
	fixtureWrite(t, svc, site, "keep.txt", "approved before restore")
	if err := os.Chmod(originalPath, 0600); err != nil {
		t.Fatal(err)
	}
	undoable := request("restore-preview", "keep.txt", "", http.StatusOK)
	result := request("restore-file", "keep.txt", undoable.ExpectedSHA, http.StatusOK)
	if result.UndoSaved == nil || !*result.UndoSaved {
		t.Fatalf("restore did not save an undo checkpoint: %+v", result)
	}
	undo := request("undo-preview", "keep.txt", "", http.StatusOK)
	if !undo.Undo || undo.Baseline.SHA != core.Hash("approved before restore") || undo.Baseline.Mode != 0600 ||
		fixtureRead(t, svc, site, "keep.txt") != "signed-keep.txt" {
		t.Fatalf("undo preview changed the file or reviewed the wrong previous content: %+v", undo)
	}
	request("restore-file", "keep.txt", undo.ExpectedSHA, http.StatusConflict)
	fixtureWrite(t, svc, site, "keep.txt", "saved by editor after preview")
	request("undo-file", "keep.txt", undo.ExpectedSHA, http.StatusConflict)
	request("undo-preview", "keep.txt", "", http.StatusConflict)
	if fixtureRead(t, svc, site, "keep.txt") != "saved by editor after preview" {
		t.Fatal("stale undo lost an intervening edit")
	}
	second := request("restore-preview", "keep.txt", "", http.StatusOK)
	request("restore-file", "keep.txt", second.ExpectedSHA, http.StatusOK)
	freshUndo := request("undo-preview", "keep.txt", "", http.StatusOK)
	if first := request("undo-file", "keep.txt", freshUndo.ExpectedSHA, http.StatusOK); !first.Undo || first.PreviousSHA != core.Hash("signed-keep.txt") {
		t.Fatalf("undo did not verify both sides of the write: %+v", first)
	}
	if fixtureRead(t, svc, site, "keep.txt") != "saved by editor after preview" {
		t.Fatal("undo did not restore the verified pre-restoration file")
	}
	request("undo-file", "keep.txt", freshUndo.ExpectedSHA, http.StatusConflict)
	final := request("restore-preview", "keep.txt", "", http.StatusOK)
	request("restore-file", "keep.txt", final.ExpectedSHA, http.StatusOK)
	setVersion(appcatalog.FileMonitorRestoreVersion)

	attributePath := filepath.Join(root, "keep.txt")
	attributeName := "user.file_monitor_test"
	attributeValue := []byte("preserve this metadata")
	if err := unix.Setxattr(attributePath, attributeName, attributeValue, 0); err != nil {
		t.Fatal(err)
	}
	request("restore-preview", "keep.txt", "", http.StatusConflict)
	attributeRead := make([]byte, len(attributeValue))
	n, err := unix.Getxattr(attributePath, attributeName, attributeRead)
	if err != nil || n != len(attributeValue) || !bytes.Equal(attributeRead, attributeValue) ||
		fixtureRead(t, svc, site, "keep.txt") != "signed-keep.txt" {
		t.Fatalf("unsupported file metadata was modified: %q %v", attributeRead, err)
	}
	if err := unix.Removexattr(attributePath, attributeName); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(root, "missing.txt")); err != nil {
		t.Fatal(err)
	}
	missing := request("restore-preview", "missing.txt", "", http.StatusOK)
	if missing.Current != nil {
		t.Fatal("missing file was reported as present")
	}
	if result := request("restore-file", "missing.txt", missing.ExpectedSHA, http.StatusOK); result.State != "restored" ||
		result.PreviousSHA != "" || fixtureRead(t, svc, site, "missing.txt") != "signed-missing.txt" {
		t.Fatalf("file recovery did not verify saved bytes: %+v", result)
	}

	if err := os.Remove(filepath.Join(root, "nested", "file.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "nested")); err != nil {
		t.Fatal(err)
	}
	request("restore-preview", "nested/file.txt", "", http.StatusConflict)
	if _, err := os.Lstat(filepath.Join(root, "nested")); !os.IsNotExist(err) {
		t.Fatal("preview created a missing parent", err)
	}
	if err := os.Remove(filepath.Join(root, "keep.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing.txt", filepath.Join(root, "keep.txt")); err != nil {
		t.Fatal(err)
	}
	request("restore-preview", "keep.txt", "", http.StatusConflict)
	if err := os.Remove(filepath.Join(root, "keep.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "missing.txt"), filepath.Join(root, "keep.txt")); err != nil {
		t.Fatal(err)
	}
	request("restore-preview", "keep.txt", "", http.StatusConflict)
	if fixtureRead(t, svc, other, "keep.txt") != "separate-website" || fixtureRead(t, svc, site, "missing.txt") != "signed-missing.txt" ||
		!bytes.Equal(read(baselinePath), baseline) || !bytes.Equal(read(policyPath), policy) {
		t.Fatal("restoration changed another site, the baseline, or monitoring configuration")
	}

	if err := os.Remove(filepath.Join(root, "keep.txt")); err != nil {
		t.Fatal(err)
	}
	// The saved metadata remains valid, but the payload itself is incomplete.
	blob := filepath.Join(filepath.Dir(baselinePath), "blobs", core.Hash("signed-missing.txt"))
	if err := os.WriteFile(blob, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	request("restore-preview", "missing.txt", "", http.StatusConflict)
}
