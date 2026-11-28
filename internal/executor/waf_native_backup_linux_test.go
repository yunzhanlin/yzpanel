//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeBackupFixture(t *testing.T) (wafNativeBackupManifest, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root Linux native-material ownership test")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"lib": 0755, "nginx": 0700, "rules": 0700} {
		if err := os.Mkdir(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string][]byte{"lib/libmodsecurity.so.3.0.17": []byte("owned library fixture"), "nginx/ngx_http_modsecurity_module.so": []byte("owned module fixture"), "rules/crs.conf": []byte("owned rule fixture"), "LICENSE": []byte("owned license fixture")} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "rules/crs.conf"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("libmodsecurity.so.3.0.17", filepath.Join(dir, "lib/libmodsecurity.so.3")); err != nil {
		t.Fatal(err)
	}
	record := wafFixtureReadyRecord()
	record.ModuleSHA = wafNativeBackupDigest([]byte("owned module fixture"))
	record.LibrarySHA = wafNativeBackupDigest([]byte("owned library fixture"))
	digest, err := runtimeTreeSHA(context.Background(), dir, record.Prefix)
	if err != nil {
		t.Fatal(err)
	}
	record.TreeSHA = digest
	m, err := captureWAFNativeBackup(context.Background(), dir, record, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	return m, dir
}

func cloneNativeBackup(t *testing.T, m wafNativeBackupManifest) wafNativeBackupManifest {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out wafNativeBackupManifest
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWAFNativeBackupCapturesCompleteTreeAndRejectsUnsafeMaterial(t *testing.T) {
	m, _ := nativeBackupFixture(t)
	if _, err := validateWAFNativeBackup(m); err != nil {
		t.Fatal(err)
	}
	privateDir, privateFile := false, false
	for _, entry := range m.Entries {
		privateDir = privateDir || entry.Path == "rules" && entry.Mode == 0700
		privateFile = privateFile || entry.Path == "rules/crs.conf" && entry.Mode == 0600
	}
	if !privateDir || !privateFile {
		t.Fatal("builder private material permissions were widened")
	}
	for name, change := range map[string]func(*wafNativeBackupManifest){
		"escaping-path":  func(v *wafNativeBackupManifest) { v.Entries[1].Path = "../outside" },
		"absolute-path":  func(v *wafNativeBackupManifest) { v.Entries[1].Path = "/etc/passwd" },
		"duplicate":      func(v *wafNativeBackupManifest) { v.Entries = append(v.Entries, v.Entries[len(v.Entries)-1]) },
		"missing-parent": func(v *wafNativeBackupManifest) { v.Entries = append(v.Entries[:2], v.Entries[3:]...) },
		"wrong-owner":    func(v *wafNativeBackupManifest) { v.Entries[0].UID = 65534 },
		"wrong-group":    func(v *wafNativeBackupManifest) { v.Entries[0].GID = 65534 },
		"writable":       func(v *wafNativeBackupManifest) { v.Entries[0].Mode = 0777 },
		"special-bits":   func(v *wafNativeBackupManifest) { v.Entries[0].Mode = 04755 },
		"changed-file": func(v *wafNativeBackupManifest) {
			for i := range v.Entries {
				if v.Entries[i].Kind == "file" {
					v.Entries[i].Data = []byte("changed")
					break
				}
			}
		},
		"unknown-type": func(v *wafNativeBackupManifest) { v.Entries[0].Kind = "fifo" },
		"escape-link": func(v *wafNativeBackupManifest) {
			for i := range v.Entries {
				if v.Entries[i].Kind == "symlink" {
					v.Entries[i].Link = "../../etc/passwd"
					v.Entries[i].Size = int64(len(v.Entries[i].Link))
					break
				}
			}
		},
		"unpatched-engine":        func(v *wafNativeBackupManifest) { v.Record.Engine = "unpatched" },
		"foreign-prefix":          func(v *wafNativeBackupManifest) { v.Record.Prefix = "/tmp/native" },
		"missing-control-binding": func(v *wafNativeBackupManifest) { v.ControlSHA256 = "" },
		"unknown-architecture":    func(v *wafNativeBackupManifest) { v.Record.Architecture = "unknown" },
		"different-nginx-target":  func(v *wafNativeBackupManifest) { v.Record.NginxReleaseID = "nginx-1.30.4" },
	} {
		t.Run(name, func(t *testing.T) {
			v := cloneNativeBackup(t, m)
			change(&v)
			if _, err := validateWAFNativeBackup(v); err == nil {
				t.Fatal("unsafe material accepted")
			}
		})
	}
}

func TestWAFNativeBackupCaptureRefusesHardlinksAndOutsideLinks(t *testing.T) {
	m, dir := nativeBackupFixture(t)
	if err := os.Link(filepath.Join(dir, "LICENSE"), filepath.Join(dir, "LICENSE-copy")); err != nil {
		t.Fatal(err)
	}
	if _, err := captureWAFNativeBackup(context.Background(), dir, m.Record, m.ControlSHA256); err == nil {
		t.Fatal("hard-linked program material accepted")
	}
	if err := os.Remove(filepath.Join(dir, "LICENSE-copy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	if _, err := captureWAFNativeBackup(context.Background(), dir, m.Record, m.ControlSHA256); err == nil {
		t.Fatal("outside program link accepted")
	}
}

func TestWAFNativeBackupUsesRecursiveDirectoryOrder(t *testing.T) {
	if !wafNativePathBefore("lib/file", "lib-extra") || wafNativePathBefore("lib-extra", "lib/file") || wafNativePathBefore("lib", "lib") {
		t.Fatal("flat lexicographic order used instead of WalkDir order")
	}
}

func TestWAFNativeBackupAuthenticatesSnapshotAndStagesWithoutActivation(t *testing.T) {
	m, _ := nativeBackupFixture(t)
	m.Record.NginxReleaseID = "nginx-system"
	dir := t.TempDir()
	// testing.T.TempDir's numbered leaf follows umask; do not assume 0700.
	// The real staging API requires an explicitly root-private parent.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || privateBackupEntry(info, true) != nil || info.Mode().Perm() != 0700 {
		t.Fatal("fixture does not satisfy the real private-parent contract", err)
	}
	manifest, files := restoreFixture(t)
	control := restoreFixtureCipher(t, manifest, files, "", nil, false)
	controlPath := filepath.Join(dir, "control.pbackup")
	passPath := filepath.Join(dir, "passphrase")
	component := filepath.Join(dir, "engine.pwaf")
	if err := os.WriteFile(controlPath, control, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passPath, []byte(restoreTestPass), 0600); err != nil {
		t.Fatal(err)
	}
	m.ControlSHA256 = wafNativeBackupDigest(control)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := encryptSystemBundle(raw, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(component, encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := InspectWAFNativeBackup(context.Background(), component, controlPath, passPath)
	if err != nil {
		t.Fatal(err)
	}
	if report.EngineInstalled || report.SiteProtectionApplied || report.WholeMachineRestored || report.Published || report.Staged {
		t.Fatal("inspection claimed activation", report)
	}
	output := filepath.Join(dir, "stage")
	report, err = StageWAFNativeBackup(context.Background(), component, controlPath, passPath, output)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Staged || report.EngineInstalled || report.SiteProtectionApplied {
		t.Fatal("staging claimed native installation", report)
	}
	st, err := os.Stat(filepath.Join(output, "native-waf.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("staged component is executable or public", err)
	}
	staged, err := os.ReadFile(filepath.Join(output, "native-waf.json"))
	var retained wafNativeBackupManifest
	if err != nil || json.Unmarshal(staged, &retained) != nil || retained.Record.NginxReleaseID != m.Record.NginxReleaseID {
		t.Fatal("offline staging lost the original Nginx build target", err)
	}
	before := st.Sys()
	if _, err = StageWAFNativeBackup(context.Background(), component, controlPath, passPath, output); err == nil {
		t.Fatal("existing destination overwritten")
	}
	after, _ := os.Stat(filepath.Join(output, "native-waf.json"))
	if !os.SameFile(st, after) || before == nil {
		t.Fatal("existing destination identity changed")
	}
	materialOutput := filepath.Join(dir, "material")
	report, err = RestoreWAFNativeMaterial(context.Background(), component, controlPath, passPath, materialOutput)
	if err != nil {
		t.Fatal(err)
	}
	if !report.MaterialRestored || report.RestoredTreeSHA256 != m.Record.TreeSHA || report.EngineInstalled || report.SiteProtectionApplied || report.WholeMachineRestored {
		t.Fatal("offline material restoration claimed activation", report)
	}
	workspace, err := os.Stat(materialOutput)
	if err != nil || workspace.Mode().Perm() != 0700 {
		t.Fatal("restored material workspace is not private", err)
	}
	for _, entry := range m.Entries {
		name := filepath.Join(materialOutput, "engine", entry.Path)
		actual, err := os.Lstat(name)
		if err != nil || uint32(actual.Mode().Perm()) != entry.Mode {
			t.Fatal("restored permissions differ", entry.Path, err)
		}
		if entry.Kind == "file" {
			data, err := os.ReadFile(name)
			if err != nil || wafNativeBackupDigest(data) != entry.SHA256 {
				t.Fatal("restored file bytes differ", entry.Path, err)
			}
		}
		if entry.Kind == "symlink" {
			link, err := os.Readlink(name)
			if err != nil || link != entry.Link {
				t.Fatal("restored library link differs", err)
			}
		}
	}
	if _, err = RestoreWAFNativeMaterial(context.Background(), component, controlPath, passPath, materialOutput); err == nil {
		t.Fatal("existing offline material overwritten")
	}
	workspaceAfter, err := os.Stat(materialOutput)
	if err != nil || !os.SameFile(workspace, workspaceAfter) {
		t.Fatal("existing offline material workspace identity changed", err)
	}
	manifest.CreatedAt = "2026-10-13T00:00:00Z"
	other := restoreFixtureCipher(t, manifest, files, "", nil, false)
	if err = os.WriteFile(controlPath, other, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = InspectWAFNativeBackup(context.Background(), component, controlPath, passPath); err == nil {
		t.Fatal("different authenticated control snapshot accepted")
	}
	if err = os.WriteFile(controlPath, control, 0600); err != nil {
		t.Fatal(err)
	}
	encrypted[len(encrypted)-1] ^= 1
	if err = os.WriteFile(component, encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = StageWAFNativeBackup(context.Background(), component, controlPath, passPath, filepath.Join(dir, "corrupt-stage")); err == nil {
		t.Fatal("damaged cipher staged")
	}
	if _, err = os.Stat(filepath.Join(dir, "corrupt-stage")); !os.IsNotExist(err) {
		t.Fatal("failed authentication wrote destination")
	}
	if _, err = RestoreWAFNativeMaterial(context.Background(), component, controlPath, passPath, filepath.Join(dir, "corrupt-material")); err == nil {
		t.Fatal("damaged cipher restored executable material")
	}
	if _, err = os.Stat(filepath.Join(dir, "corrupt-material")); !os.IsNotExist(err) {
		t.Fatal("failed authentication wrote material destination")
	}
}
