package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/appcatalog"
)

func TestFileMonitorRestoreRequiresAdminCSRFAndInstalledRelease(t *testing.T) {
	store := testStore(t)
	full := MenuPermissionCatalog()
	menus := make([]string, 0, len(full))
	for _, item := range full {
		menus = append(menus, item.ID)
	}
	accessUser(t, store, "restore-admin", "admin", menus)
	accessUser(t, store, "restore-limited", "admin", []string{"security"})
	if _, err := store.CreateSite("Restore fixture", "restore-fixture", "restore-fixture-site", "fixture"); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := store.DB.QueryRow("SELECT id FROM sites WHERE slug='restore-fixture'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	const base = "/api/app-modules/file-monitor/"
	const native = "/v1/app-modules/file-monitor"
	token := strings.Repeat("a", 64)
	original := FileMonitorRestoreInput{SiteID: id, Path: "index.html"}
	toJSON := func(in FileMonitorRestoreInput) string {
		raw, _ := json.Marshal(in)
		return string(raw)
	}
	var read, execute int
	version := appcatalog.FileMonitorPolicyPageVersion
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var result any
		switch r.URL.Path {
		case native:
			read++
			result = map[string]any{"status": SoftwareAppStatus{ID: "file-monitor", Installed: true, Healthy: true, Version: version}}
		case native + "/restore-preview", native + "/restore-file", native + "/undo-preview", native + "/undo-file":
			execute++
			var in FileMonitorRestoreInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.SiteID != id || in.Path != original.Path {
				t.Fatalf("invalid executor request: %+v %v", in, err)
			}
			state := "ready"
			if strings.HasSuffix(r.URL.Path, "-file") {
				if in.ExpectedSHA != token {
					t.Fatal("the actual preview token was not forwarded")
				}
				state = "restored"
			}
			result = FileMonitorRestoreReport{SiteID: id, Path: in.Path, Baseline: FileMonitorRestoreFile{SHA: token, Size: 10, Mode: 0644}, State: state, ExpectedSHA: token, Undo: strings.Contains(r.URL.Path, "/undo-")}
		default:
			t.Fatalf("unexpected executor request %s %s", r.Method, r.URL)
		}
		raw, _ := json.Marshal(result)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	admin, csrf := login("restore-admin")
	limited, limitedCSRF := login("restore-limited")
	if w := request(http.MethodPost, base+"restore-preview", toJSON(original), limited, limitedCSRF); w.Code != http.StatusForbidden {
		t.Fatal("limited administrator read private backup", w.Code)
	}
	if w := request(http.MethodPost, base+"restore-file", toJSON(original), admin, "wrong-csrf"); w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF was admitted", w.Code)
	}
	if w := request(http.MethodPost, base+"undo-preview", toJSON(original), limited, limitedCSRF); w.Code != http.StatusForbidden {
		t.Fatal("limited administrator read private undo checkpoint", w.Code)
	}
	if read != 0 || execute != 0 {
		t.Fatal("refused requests reached the root executor")
	}
	if w := request(http.MethodPost, base+"restore-preview", toJSON(original), admin, csrf); w.Code != http.StatusConflict || execute != 0 {
		t.Fatal("the historical signed app borrowed the new handler", w.Code)
	}
	version = appcatalog.FileMonitorRestoreVersion
	if w := request(http.MethodPost, base+"restore-file", toJSON(original), admin, csrf); w.Code != http.StatusBadRequest || execute != 0 {
		t.Fatal("restore without a preview token was admitted", w.Code)
	}
	if w := request(http.MethodPost, base+"restore-preview", toJSON(original), admin, csrf); w.Code != http.StatusOK {
		t.Fatalf("authorized backup preview failed: %d %s", w.Code, w.Body)
	}
	original.ExpectedSHA = token
	if w := request(http.MethodPost, base+"restore-file", toJSON(original), admin, csrf); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), `"audit_saved":true`) || execute != 2 {
		t.Fatalf("authorized restore failed: %d %s", w.Code, w.Body)
	}
	original.ExpectedSHA = ""
	if w := request(http.MethodPost, base+"undo-preview", toJSON(original), admin, csrf); w.Code != http.StatusConflict || execute != 2 {
		t.Fatal("1.4.5 used the new undo route", w.Code)
	}
	version = appcatalog.FileMonitorUndoVersion
	if w := request(http.MethodPost, base+"undo-preview", toJSON(original), admin, csrf); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "\"undo\":true") {
		t.Fatalf("authorized undo preview failed: %d %s", w.Code, w.Body)
	}
	original.ExpectedSHA = token
	if w := request(http.MethodPost, base+"undo-file", toJSON(original), admin, csrf); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "\"undo\":true") || !strings.Contains(w.Body.String(), "\"audit_saved\":true") || execute != 4 {
		t.Fatalf("authorized undo failed: %d %s", w.Code, w.Body)
	}
}
