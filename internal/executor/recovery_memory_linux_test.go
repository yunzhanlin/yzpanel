//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestRecoverySetMemoryAdmissionIncludesServiceAndAncestorHeadroom(t *testing.T) {
	unit := "/sys/fs/cgroup/system.slice/system-panel\\x2dinstall.slice/panel-install@owned.service"
	parent := filepath.Dir(unit)
	for _, c := range []struct {
		name   string
		values map[string]string
		allow  bool
	}{
		{"physical-enough", nil, true},
		{"physical-short", map[string]string{"/proc/meminfo": "MemAvailable: 393215 kB\n"}, false},
		{"exact-floor", map[string]string{"/proc/meminfo": "MemAvailable: 393216 kB\n"}, true},
		{"own-hard-256", map[string]string{unit + "/memory.max": strconv.Itoa(256 << 20)}, false},
		{"own-high", map[string]string{unit + "/memory.high": strconv.Itoa(512 << 20), unit + "/memory.current": strconv.Itoa(129 << 20)}, false},
		{"ancestor", map[string]string{parent + "/memory.max": strconv.Itoa(512 << 20), parent + "/memory.current": strconv.Itoa(256 << 20)}, false},
		{"unknown-group", map[string]string{"/proc/self/cgroup": "3:memory:/legacy\n"}, false},
		{"unknown-limit", map[string]string{unit + "/memory.max": "<unreadable>"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := admitRecoverySetKDF(buildMemoryFixture(c.values))
			if (err == nil) != c.allow || err != nil && !errors.Is(err, errRecoverySetMemory) {
				t.Fatal(c.name, err)
			}
		})
	}
}

// Opt in by the real cgroup state, not a synthetic memory reader. This test
// demonstrates rejection under the existing QA cap; it is not a positive
// encryption/portable recovery qualification.
func TestRecoverySetActualLowMemoryRefusesBeforeDispatchOrCipherIO(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private recovery resource admission")
	}
	available, err := runtimeBuildMemory(os.ReadFile)
	if err != nil || available >= recoverySetKDFMemoryMinimum {
		t.Skip("requires an actual constrained cgroup with less than KDF headroom")
	}
	var output bytes.Buffer
	if err = streamRecoverySet(context.Background(), &output, recoverySetManifest{}, nil, nil, restoreTestPass); !errors.Is(err, errRecoverySetMemory) || output.Len() != 0 {
		t.Fatal("encryption wrote before resource admission", output.Len(), err)
	}
	input := bytes.NewReader([]byte("not consumed before memory admission"))
	if _, err = inspectRecoverySetStream(context.Background(), input, restoreTestPass); !errors.Is(err, errRecoverySetMemory) || input.Len() != len("not consumed before memory admission") {
		t.Fatal("decryption consumed input before resource admission", err)
	}
	root := t.TempDir()
	if err = os.MkdirAll(filepath.Join(root, "var/backups/panel"), 0700); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	in := core.RecoveryExportRequest{ID: core.ID(), Backup: core.SystemBackup{ID: core.ID(), Format: "panel-backup-v2", SHA256: core.Hash("control"), Bytes: 100, Files: 2, Schema: 54, Arch: "amd64", CreatedAt: core.Now()}, Passphrase: restoreTestPass}
	mux := http.NewServeMux()
	s.recoveryExportRoutes(mux)
	raw, _ := json.Marshal(in)
	post := func() {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/recovery-exports", bytes.NewReader(raw)))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "内存") {
			t.Fatal("normal handler did not explain resource rejection", w.Code, w.Body.String())
		}
		var rejection map[string]string
		if json.Unmarshal(w.Body.Bytes(), &rejection) != nil || len(rejection) != 3 || rejection["code"] != core.RecoveryExportMemoryRejectionCode || rejection["operation_id"] != in.ID {
			t.Fatal("rejection is not bound to the original operation", w.Body.String())
		}
	}
	post()
	work := filepath.Join(s.recoveryExportBasePath(), in.ID)
	if _, err = os.Lstat(filepath.Join(work, "journal.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected request published running/failed task state", err)
	}
	entries, err := os.ReadDir(work)
	if err != nil || len(entries) != 1 || entries[0].Name() != "lock" {
		t.Fatal("rejected request left a cipher or unknown artifact", entries, err)
	}
	before := intrusionUpgradeInventory(t, root)
	post() // Same original ID remains eligible; no fake failed terminal exists.
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, root)) {
		t.Fatal("same low-memory request changed original workspace")
	}
	// Existing terminal evidence must remain readable/replayable, without KDF.
	saved, w, j := recoveryJobFixture(t)
	j.Status.State = "failed"
	j.Status.Error = "retained original failure"
	if err = w.save(j); err != nil {
		t.Fatal(err)
	}
	w.close()
	jraw, err := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := saved.startRecoveryExport(core.RecoveryExportRequest{ID: j.Status.ID, Backup: j.Status.Backup, Passphrase: restoreTestPass})
	after, readErr := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if err != nil || readErr != nil || got != j.Status || !bytes.Equal(jraw, after) {
		t.Fatal("low memory altered prior terminal evidence", err, readErr)
	}
}
