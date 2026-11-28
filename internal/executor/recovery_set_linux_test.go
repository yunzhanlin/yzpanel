//go:build linux

package executor

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"local/panel/internal/core"
)

func recoverySetTestControl(t *testing.T, v verifiedSystemBundle) []byte {
	t.Helper()
	m, contents := restoreFixture(t)
	contents["var/lib/panel/panel.db"] = v.files["var/lib/panel/panel.db"]
	m.Schema = 52
	for i, e := range m.Entries {
		sum := sha256.Sum256(contents[e.Path])
		m.Entries[i].Size = int64(len(contents[e.Path]))
		m.Entries[i].SHA256 = hex.EncodeToString(sum[:])
	}
	return restoreFixtureCipher(t, m, contents, "", nil, false)
}

func recoverySetTestFiles(t *testing.T) (string, string, string, string, []byte) {
	t.Helper()
	siteID := "11111111111111111111111111111111"
	backupID := core.ID()
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	writer, err := zw.Create("public/index.html")
	if err != nil {
		t.Fatal(err)
	}
	writer.Write([]byte("recovery public fixture"))
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := zipped.Bytes()
	sum := sha256.Sum256(data)
	b := core.SiteBackup{ID: backupID, SiteID: siteID, Format: "zip", Files: 1, SourceBytes: 23, Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), CreatedAt: "2026-10-12T00:00:00Z"}
	meta, _ := json.Marshal(b)
	dir := filepath.Join(siteBackups, siteID)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, backupID+".zip")
	if err = os.WriteFile(archive, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, backupID+".json"), meta, 0600); err != nil {
		t.Fatal(err)
	}
	extra := `DELETE FROM mysql_databases; INSERT INTO site_backups VALUES('` + backupID + `','` + siteID + `','zip',1,23,` + jsonNumber(int64(len(data))) + `,'` + b.SHA256 + `','` + b.CreatedAt + `');`
	v := recoveryTestSnapshot(t, extra)
	control := recoverySetTestControl(t, v)
	base := t.TempDir()
	// testing.TempDir's numbered child inherits the runner's umask. This
	// export fixture must explicitly satisfy the same private-parent contract
	// as a real backup directory, including under the Executor's 0027 mask.
	if err = os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(base, core.ID()+".pbackup")
	password := filepath.Join(base, "pass")
	output := filepath.Join(base, "complete.prset.age")
	if err = os.WriteFile(input, control, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(password, []byte(restoreTestPass), 0600); err != nil {
		t.Fatal(err)
	}
	return input, password, output, archive, control
}

func jsonNumber(n int64) string { raw, _ := json.Marshal(n); return string(raw) }

func TestRecoverySetEncryptedExportInspectionAndNoOverwrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root encrypted recovery set")
	}
	original := siteBackups
	siteBackups = filepath.Join(t.TempDir(), "backups")
	defer func() { siteBackups = original }()
	input, password, output, source, _ := recoverySetTestFiles(t)
	report, err := ExportRecoverySet(context.Background(), input, password, output)
	if err != nil || !report.Published || report.Members != 1 || report.RestoreDestinationWritten || report.WholeMachineRestored {
		t.Fatal(report, err)
	}
	cipher, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cipher)
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 || report.CipherBytes != int64(len(cipher)) || report.CipherSHA256 != hex.EncodeToString(sum[:]) || bytes.Contains(cipher, []byte("public/index.html")) || bytes.Contains(cipher, []byte("recovery public fixture")) {
		t.Fatal("plaintext leak or cipher receipt mismatch", report, err)
	}
	if _, err = ExportRecoverySet(context.Background(), input, password, output); err == nil {
		t.Fatal("existing output replaced")
	}
	after, _ := os.ReadFile(output)
	if !bytes.Equal(cipher, after) {
		t.Fatal("existing output changed")
	}
	if err = os.Remove(source); err != nil {
		t.Fatal(err)
	}
	inspected, err := InspectRecoverySet(context.Background(), output, password)
	if err != nil || inspected.ID != report.ID || inspected.CipherSHA256 != report.CipherSHA256 || inspected.Published || inspected.RestoreDestinationWritten || inspected.WholeMachineRestored {
		t.Fatal("offline inspection depended on source or wrote data", inspected, err)
	}
	for _, kind := range []string{"wrong_password", "truncated", "trailing_cipher", "tampered_cipher", "unsafe_mode", "input_symlink"} {
		t.Run(kind, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "bad.prset.age")
			data := append([]byte(nil), cipher...)
			pass := password
			switch kind {
			case "wrong_password":
				pass = filepath.Join(t.TempDir(), "bad-pass")
				os.WriteFile(pass, []byte("deliberately-wrong-passphrase"), 0600)
			case "truncated":
				data = data[:len(data)-1]
			case "trailing_cipher":
				data = append(data, 1)
			case "tampered_cipher":
				data[len(data)-20] ^= 1
			}
			if err := os.WriteFile(name, data, 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "unsafe_mode" {
				os.Chmod(name, 0644)
			}
			if kind == "input_symlink" {
				os.Remove(name)
				os.Symlink(output, name)
			}
			if _, err := InspectRecoverySet(context.Background(), name, pass); err == nil {
				t.Fatal("invalid encrypted set accepted")
			}
		})
	}
}

func TestRecoverySetMissingArtifactsRefusePublication(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root encrypted recovery set")
	}
	v := recoveryTestSnapshot(t, "")
	base := t.TempDir()
	input, password, output := filepath.Join(base, "control.pbackup"), filepath.Join(base, "pass"), filepath.Join(base, "blocked.prset.age")
	os.WriteFile(input, recoverySetTestControl(t, v), 0600)
	os.WriteFile(password, []byte(restoreTestPass), 0600)
	if _, err := ExportRecoverySet(context.Background(), input, password, output); err == nil {
		t.Fatal("incomplete business set exported")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("failed export published output", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ExportRecoverySet(ctx, input, password, output); err == nil {
		t.Fatal("cancelled export succeeded")
	}
}

// Run with the exact reviewed Linux CLI supplied by the Root acceptance runner.
// Kill only the child we started, after observing its anonymous output inode.
func TestRecoverySetCLIInterruptionKeepsOutputUnpublished(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Root encrypted recovery CLI")
	}
	cli := os.Getenv("PANEL_RECOVERY_TEST_CLI")
	if cli == "" {
		t.Skip("reviewed CLI supplied by Linux acceptance runner")
	}
	if !filepath.IsAbs(cli) {
		t.Fatal("CLI must have an absolute reviewed path")
	}
	info, err := os.Lstat(cli)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		t.Fatal("untrusted CLI", err)
	}
	original := siteBackups
	siteBackups = filepath.Join(t.TempDir(), "backups")
	defer func() { siteBackups = original }()
	// The child CLI uses fixed production backup roots. This interrupted export
	// has no business resources and reaches publication staging with metadata.
	v := recoveryTestSnapshot(t, "DELETE FROM sites; DELETE FROM mysql_databases;")
	base := t.TempDir()
	input, password, output := filepath.Join(base, "control.pbackup"), filepath.Join(base, "pass"), filepath.Join(base, "interrupted.prset.age")
	if err = os.WriteFile(input, recoverySetTestControl(t, v), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(password, []byte(restoreTestPass), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "--export-recovery-set", input, "--passphrase-file", password, "--recovery-set-output", output)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	observed := false
	for ctx.Err() == nil {
		fds, _ := os.ReadDir(filepath.Join("/proc", jsonNumber(int64(cmd.Process.Pid)), "fd"))
		for _, fd := range fds {
			name, _ := os.Readlink(filepath.Join("/proc", jsonNumber(int64(cmd.Process.Pid)), "fd", fd.Name()))
			if strings.HasPrefix(name, base+"/#") && strings.HasSuffix(name, "(deleted)") {
				observed = true
				break
			}
		}
		if observed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !observed {
		t.Fatal("no anonymous export handle observed", stderr.String())
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err == nil {
		t.Fatal("interrupted child returned success")
	}
	if _, err = os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("interrupted export published output", err)
	}
	after, err := os.ReadDir(base)
	if err != nil || len(before) != len(after) {
		t.Fatal("interruption left a named staging artifact", err)
	}
	t.Logf("actual private export child PID %d SIGKILL after anonymous inode observed; no output published", cmd.Process.Pid)
}

func recoverySetTestEnvelope(t *testing.T, m recoverySetManifest, control []byte, contents map[string][]byte, extra string) []byte {
	t.Helper()
	var out bytes.Buffer
	r, err := age.NewScryptRecipient(restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	ew, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(ew)
	tw := tar.NewWriter(gz)
	raw, _ := json.Marshal(m)
	if err = writeRecoveryTarBytes(tw, "manifest.json", raw); err != nil {
		t.Fatal(err)
	}
	if err = writeRecoveryTarBytes(tw, "control.pbackup", control); err != nil {
		t.Fatal(err)
	}
	for _, member := range m.Members {
		if err = writeRecoveryTarBytes(tw, member.Path, contents[member.Path]); err != nil {
			t.Fatal(err)
		}
	}
	if extra != "" {
		if err = writeRecoveryTarBytes(tw, extra, []byte("extra")); err != nil {
			t.Fatal(err)
		}
	}
	if err = tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ew.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestRecoverySetSQLInstanceIdentityAndManifestBoundaries(t *testing.T) {
	first, second := []byte("CREATE TABLE a(id INT);\n"), []byte("CREATE TABLE b(id INT);\n")
	sumA, sumB := sha256.Sum256(first), sha256.Sum256(second)
	extra := `DELETE FROM sites; UPDATE mysql_backups SET version='8.4.11',bytes=` + jsonNumber(int64(len(first))) + `,sha256='` + hex.EncodeToString(sumA[:]) + `'; INSERT INTO mysql_backups VALUES('99999999999999999999999999999999','66666666666666666666666666666666','44444444444444444444444444444444','8.4.11',` + jsonNumber(int64(len(second))) + `,'` + hex.EncodeToString(sumB[:]) + `','2026-10-12T00:00:00Z');`
	v := recoveryTestSnapshot(t, extra)
	control := recoverySetTestControl(t, v)
	decoded, err := verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	report, candidates, err := recoverySnapshotInventory(context.Background(), decoded)
	if err != nil {
		t.Fatal(err)
	}
	members, err := recoverySetMembers(candidates)
	if err != nil || len(members) != 2 {
		t.Fatal(members, err)
	}
	m := recoverySetManifest{Format: recoverySetFormat, Scope: recoverySetScope, ID: core.ID(), CreatedAt: core.Now(), Consistency: "independent-artifact-times", Snapshot: core.SystemBackup{Format: decoded.manifest.Format, Bytes: int64(len(control)), SHA256: decoded.digest, Files: len(decoded.manifest.Entries), Schema: 52, Arch: decoded.manifest.Arch, CreatedAt: decoded.manifest.CreatedAt}, Runtimes: report.Runtimes, Members: members}
	contents := map[string][]byte{members[0].Path: first, members[1].Path: second}
	for _, kind := range []string{"valid", "cross_instance_manifest", "member_hash_tamper", "extra_member", "traversal_path"} {
		t.Run(kind, func(t *testing.T) {
			copyM := m
			raw, _ := json.Marshal(m)
			json.Unmarshal(raw, &copyM)
			body := map[string][]byte{}
			for k, v := range contents {
				body[k] = v
			}
			extra := ""
			switch kind {
			case "cross_instance_manifest":
				copyM.Members[0].MySQL.ServerID = copyM.Members[1].MySQL.ServerID
			case "member_hash_tamper":
				body[members[0].Path] = bytes.Repeat([]byte("x"), len(first))
			case "extra_member":
				extra = "unregistered.sql"
			case "traversal_path":
				copyM.Members[0].Path = "../outside.sql"
				body[copyM.Members[0].Path] = first
			}
			cipher := recoverySetTestEnvelope(t, copyM, control, body, extra)
			r, err := inspectRecoverySetStream(context.Background(), bytes.NewReader(cipher), restoreTestPass)
			if (err == nil) != (kind == "valid") || r.RestoreDestinationWritten || r.WholeMachineRestored {
				t.Fatal("manifest boundary failure", r, err)
			}
		})
	}
	if _, err := decodeRecoverySetManifest([]byte(`{"format":"wrong"}`)); err == nil {
		t.Fatal("unrecognized format accepted")
	}
	if _, err := decodeRecoverySetManifest(append(bytes.Repeat([]byte(" "), recoverySetManifestMax), byte('{'))); err == nil {
		t.Fatal("oversized manifest accepted")
	}
	if _, err := recoverySetMembers([]recoveryCandidate{{item: core.RecoveryComponent{Kind: "site"}}}); err == nil {
		t.Fatal("missing identity accepted")
	}
}
