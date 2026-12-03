//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

func recoveryStageFixture(t *testing.T) (string, string, []byte, recoverySetManifest, []byte, []byte) {
	t.Helper()
	original := siteBackups
	siteBackups = filepath.Join(privateFixtureDir(t), "source")
	t.Cleanup(func() { siteBackups = original })
	input, password, output, archive, control := recoverySetTestFiles(t)
	if _, err := ExportRecoverySet(context.Background(), input, password, output); err != nil {
		t.Fatal(err)
	}
	cipher, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	inventory, candidates, err := recoverySnapshotInventory(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	members, err := recoverySetMembers(candidates)
	if err != nil || len(members) != 1 {
		t.Fatal(members, err)
	}
	m := recoverySetManifest{Format: recoverySetFormat, Scope: recoverySetScope, ID: core.ID(), CreatedAt: core.Now(), Consistency: "independent-artifact-times", Snapshot: core.SystemBackup{Format: v.manifest.Format, Bytes: int64(len(control)), SHA256: v.digest, Files: len(v.manifest.Entries), Schema: 52, Arch: v.manifest.Arch, CreatedAt: v.manifest.CreatedAt}, ArchivedSitesExcluded: inventory.ArchivedSitesExcluded, Runtimes: inventory.Runtimes, Members: members}
	// The staging consumer must work without any original local backup path.
	if err := os.RemoveAll(siteBackups); err != nil {
		t.Fatal(err)
	}
	return output, password, cipher, m, data, control
}

func TestRecoverySetStagingPortableAndNoOverwrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root recovery staging")
	}
	input, password, cipher, _, data, control := recoveryStageFixture(t)
	output := filepath.Join(privateFixtureDir(t), "verified-stage")
	r, err := StageRecoverySet(context.Background(), input, password, output)
	sum := sha256.Sum256(cipher)
	if err != nil || !r.StagingPublished || r.StagedFiles != 3 || r.Members != 1 || r.StagingDirectory != output || r.Published || r.RestoreDestinationWritten || r.WholeMachineRestored || r.CipherSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal(r, err)
	}
	var manifest recoverySetManifest
	raw, err := os.ReadFile(filepath.Join(output, "manifest.json"))
	if err != nil || json.Unmarshal(raw, &manifest) != nil || manifest.ID != r.ID {
		t.Fatal("staged manifest", err)
	}
	for name, want := range map[string][]byte{"control.pbackup": control, manifest.Members[0].Path: data} {
		got, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("staged content changed", name, err)
		}
	}
	identities := map[string]syscall.Stat_t{}
	if err := filepath.Walk(output, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || info.Mode().Perm() != 0600 && !info.IsDir() || info.IsDir() && info.Mode().Perm() != 0700 || !info.IsDir() && st.Nlink != 1 {
			t.Fatalf("staging permissions/type: %s %s", path, info.Mode())
		}
		identities[path] = *st
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := StageRecoverySet(context.Background(), input, password, output); err == nil {
		t.Fatal("existing staging directory replaced")
	}
	pass, _ := os.ReadFile(password)
	verified, err := verifyExistingRecoveryStage(context.Background(), input, strings.TrimRight(string(pass), "\r\n"), output)
	if err != nil || verified.CipherSHA256 != r.CipherSHA256 || verified.StagedFiles != r.StagedFiles {
		t.Fatal("existing stage authentication", verified, err)
	}
	for path, before := range identities {
		info, err := os.Lstat(path)
		if err != nil || before.Ino != info.Sys().(*syscall.Stat_t).Ino || before.Dev != info.Sys().(*syscall.Stat_t).Dev {
			t.Fatal("existing staged inode changed", path, err)
		}
	}
	existing := filepath.Join(privateFixtureDir(t), "keep")
	os.WriteFile(existing, []byte("original"), 0600)
	if _, err := StageRecoverySet(context.Background(), input, password, existing); err == nil {
		t.Fatal("existing regular file replaced")
	}
	keep, _ := os.ReadFile(existing)
	if string(keep) != "original" {
		t.Fatal("existing file changed")
	}
}

func TestRecoverySetResumeAuthenticatedPartialPreservesOriginalInodes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root partial staging")
	}
	input, pass, _, _, _, _ := recoveryStageFixture(t)
	password, _ := os.ReadFile(pass)
	secret := strings.TrimRight(string(password), "\r\n")
	output := filepath.Join(privateFixtureDir(t), "partial")
	r, err := stageRecoverySetPassword(context.Background(), input, secret, output)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(output, "manifest.json"))
	m, err := decodeRecoverySetManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(output, m.Members[0].Path)
	original, _ := os.Lstat(file)
	data, _ := os.ReadFile(file)
	if len(data) < 2 {
		t.Fatal("fixture too small")
	}
	if err = os.Truncate(file, int64(len(data)/2)); err != nil {
		t.Fatal(err)
	}
	got, err := resumeRecoveryStage(context.Background(), input, secret, output)
	if err != nil || got.CipherSHA256 != r.CipherSHA256 {
		t.Fatal(got, err)
	}
	after, _ := os.Lstat(file)
	actual, _ := os.ReadFile(file)
	if original.Sys().(*syscall.Stat_t).Ino != after.Sys().(*syscall.Stat_t).Ino || !bytes.Equal(data, actual) {
		t.Fatal("partial file replaced or data changed")
	}
}

func TestRecoverySetStagingRejectsInvalidInputs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root recovery staging")
	}
	_, password, cipher, _, _, _ := recoveryStageFixture(t)
	for _, kind := range []string{"wrong_password", "truncated", "trailing_cipher", "tampered_cipher", "unsafe_parent", "input_symlink", "input_hardlink", "parent_symlink"} {
		t.Run(kind, func(t *testing.T) {
			base := privateFixtureDir(t)
			input := filepath.Join(base, "input.age")
			output := filepath.Join(base, "stage")
			body := append([]byte(nil), cipher...)
			pass := password
			switch kind {
			case "wrong_password":
				pass = filepath.Join(base, "pass")
				os.WriteFile(pass, []byte("wrong-test-passphrase"), 0600)
			case "truncated":
				body = body[:len(body)-1]
			case "trailing_cipher":
				body = append(body, 1)
			case "tampered_cipher":
				body[len(body)-20] ^= 1
			}
			if err := os.WriteFile(input, body, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "unsafe_parent":
				os.Chmod(base, 0755)
			case "input_symlink":
				os.Symlink(input, input+"-link")
				input += "-link"
			case "input_hardlink":
				os.Link(input, input+"-link")
			case "parent_symlink":
				os.Mkdir(filepath.Join(base, "actual"), 0700)
				os.Symlink("actual", filepath.Join(base, "alias"))
				output = filepath.Join(base, "alias", "stage")
			}
			if _, err := StageRecoverySet(context.Background(), input, pass, output); err == nil {
				t.Fatal("invalid staging input accepted")
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("invalid staging published output", err)
			}
			pending, _ := filepath.Glob(filepath.Join(base, ".recovery-stage-*"))
			if len(pending) != 0 {
				t.Fatal("failed staging did not roll back own paths", pending)
			}
		})
	}
}

func TestRecoverySetStagingManifestFailureRollsBack(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root recovery staging")
	}
	_, password, _, manifest, data, control := recoveryStageFixture(t)
	for _, kind := range []string{"wrong_digest", "extra_member", "traversal", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			m := manifest
			raw, _ := json.Marshal(manifest)
			json.Unmarshal(raw, &m)
			body := map[string][]byte{m.Members[0].Path: data}
			extra := ""
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "wrong_digest":
				body[m.Members[0].Path] = bytes.Repeat([]byte("x"), len(data))
			case "extra_member":
				extra = "unregistered.sql"
			case "traversal":
				m.Members[0].Path = "../outside.sql"
				body[m.Members[0].Path] = data
			case "cancelled":
				cancel()
			}
			base := privateFixtureDir(t)
			input, output := filepath.Join(base, "input.age"), filepath.Join(base, "stage")
			os.WriteFile(input, recoverySetTestEnvelope(t, m, control, body, extra), 0600)
			if _, err := StageRecoverySet(ctx, input, password, output); err == nil {
				t.Fatal("invalid member/cancellation accepted")
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("failed member staging published output", err)
			}
			pending, _ := filepath.Glob(filepath.Join(base, ".recovery-stage-*"))
			if len(pending) != 0 {
				t.Fatal("failure retained own temporary entries", pending)
			}
		})
	}
}

func TestRecoverySetStagingCLIInterruptionKeepsDestinationAbsent(t *testing.T) {
	cli := os.Getenv("PANEL_RECOVERY_TEST_CLI")
	if os.Geteuid() != 0 || cli == "" {
		t.Skip("requires the reviewed root CLI")
	}
	input, password, _, _, _, _ := recoveryStageFixture(t)
	base := privateFixtureDir(t)
	output := filepath.Join(base, "stage")
	cmd := exec.Command(cli, "--stage-recovery-set", input, "--passphrase-file", password, "--recovery-stage-output", output)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(10 * time.Second)
	observed := ""
	for time.Now().Before(deadline) {
		paths, _ := filepath.Glob(filepath.Join(base, ".recovery-stage-*"))
		if len(paths) == 1 {
			observed = paths[0]
			break
		}
		time.Sleep(time.Millisecond)
	}
	if observed == "" {
		t.Fatal("did not observe live private staging", logs.String())
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("interrupted staging returned success")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("interrupted staging published output", err)
	}
	info, err := os.Lstat(observed)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 || !strings.HasPrefix(filepath.Base(observed), ".recovery-stage-") {
		t.Fatal("interrupted private staging was unsafe", err)
	}
	t.Logf("actual staging child PID %d SIGKILL after its private directory appeared; destination absent", cmd.Process.Pid)
}
