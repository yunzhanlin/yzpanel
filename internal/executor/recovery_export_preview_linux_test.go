//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRecoveryExportPreviewRefusesUnfinishedForgedAndUnencrypted(t *testing.T) {
	s, w, j := recoveryJobFixture(t)
	if _, err := s.previewRecoveryExport(context.Background(), core.RecoveryExportPreviewRequest{Export: j.Status, Passphrase: "private-preview-password"}); err == nil {
		t.Fatal("unfinished accepted")
	}
	data := []byte("not an authenticated age collection")
	path := filepath.Join(w.path, "full.prset.age")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	j.Status.State, j.Status.Phase, j.Status.Format, j.Status.Bytes, j.Status.SHA256 = "succeeded", "complete", recoverySetFormat, int64(len(data)), core.Hash(string(data))
	if err := w.recordArtifact(context.Background(), &j, "full.prset.age"); err != nil {
		t.Fatal(err)
	}
	if err := w.save(j); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	in := core.RecoveryExportPreviewRequest{Export: j.Status, Passphrase: "private-preview-password"}
	if locked, err := w.lockGlobal(); err != nil || !locked {
		t.Fatal(locked, err)
	}
	if _, err := s.previewRecoveryExport(context.Background(), in); err == nil {
		t.Fatal("simultaneous resource authentication accepted")
	}
	w.globalLock.Close()
	w.globalLock = nil
	if _, err := s.previewRecoveryExport(context.Background(), in); err == nil {
		t.Fatal("unencrypted accepted")
	}
	in.Export.Bytes++
	if _, err := s.previewRecoveryExport(context.Background(), in); err == nil {
		t.Fatal("changed identity accepted")
	}
	after, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if string(before) != string(after) {
		t.Fatal("preview wrote receipt")
	}
	actual, _ := os.ReadFile(path)
	if string(actual) != string(data) {
		t.Fatal("preview altered original")
	}
}

func TestRecoveryExportPreviewActualOriginalCompletedCollection(t *testing.T) {
	if os.Getenv("PANEL_RECOVERY_PREVIEW_ACTUAL") != "1" {
		t.Skip("explicit original completed collection read-only probe")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	const id = "3cadffe4aff8ae6fe7c7e860730468cb"
	s := New(Config{SystemRoot: "/"})
	w, err := s.openRecoveryExportWork(id, false)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	j, err := w.read()
	if err != nil {
		t.Fatal(err)
	}
	// Use the actual Core projection, including the earlier reservation time.
	db, err := sql.Open("sqlite", "file:/var/lib/panel/panel.db?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := &core.Store{DB: db}
	coreExport, err := store.RecoveryExport(id)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := readPrivateSystemRestoreFile("/var/lib/panel-m266-qa/ordinary575-backup-password", 258)
	if err != nil {
		t.Fatal(err)
	}
	password := strings.TrimRight(string(pass), "\r\n")
	file := filepath.Join(w.path, "full.prset.age")
	before, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	journalBefore, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	journalIdentityBefore, err := os.Lstat(filepath.Join(w.path, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawBefore, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	hashBefore := sha256.Sum256(rawBefore)
	if hex.EncodeToString(hashBefore[:]) != "71b8e7afb683e043dd420608df6c3d3f31a37da78b8b14a0791c3f0baeaa2ca0" {
		t.Fatal("original input drift")
	}
	m := http.NewServeMux()
	s.recoveryExportRoutes(m)
	for _, kind := range []string{"valid", "wrong_password", "changed_identity", "unknown_field", "unexpected_query"} {
		t.Run(kind, func(t *testing.T) {
			in := core.RecoveryExportPreviewRequest{Export: coreExport, Passphrase: password}
			path := "/v1/recovery-exports/" + id + "/preview"
			if kind == "wrong_password" {
				in.Passphrase = "wrong-password-long"
			}
			if kind == "changed_identity" {
				in.Export.SHA256 = core.Hash("other")
			}
			if kind == "unexpected_query" {
				path += "?file=/etc/passwd"
			}
			raw, _ := json.Marshal(in)
			if kind == "unknown_field" {
				raw = append([]byte(`{"destination":"/etc",`), raw[1:]...)
			}
			r := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
			out := httptest.NewRecorder()
			m.ServeHTTP(out, r)
			if strings.Contains(out.Body.String(), password) || strings.Contains(out.Body.String(), "wrong-password-long") {
				t.Fatal("password disclosed")
			}
			if kind == "valid" {
				var p core.RecoveryExportPreview
				if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &p) != nil || !core.ValidRecoveryExportPreview(j.Status, p) || p.Members != 1 || p.NativeWAFComponents != 2 {
					t.Fatal(out.Code, out.Body.String())
				}
			} else if out.Code == 200 {
				t.Fatal("invalid preview accepted", out.Body.String())
			}
		})
	}
	after, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	journalAfter, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	journalIdentityAfter, err := os.Lstat(filepath.Join(w.path, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawAfter, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	hashAfter := sha256.Sum256(rawAfter)
	b, a := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	jb, ja := journalIdentityBefore.Sys().(*syscall.Stat_t), journalIdentityAfter.Sys().(*syscall.Stat_t)
	if hashBefore != hashAfter || b.Dev != a.Dev || b.Ino != a.Ino || b.Mtim != a.Mtim || b.Ctim != a.Ctim || string(journalBefore) != string(journalAfter) {
		t.Fatal("read-only preview changed original identity")
	}
	if jb.Dev != ja.Dev || jb.Ino != ja.Ino || jb.Mtim != ja.Mtim || jb.Ctim != ja.Ctim {
		t.Fatal("read-only preview replaced same-byte journal")
	}
	t.Log("original installed576 collection fully authenticated; same ciphertext inode/SHA and journal preserved; no new generation or restoration")
}
