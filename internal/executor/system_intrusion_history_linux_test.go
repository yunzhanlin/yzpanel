//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func systemIntrusionHistoryFixture(t *testing.T) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	s := New(Config{SystemRoot: root, SecurityDir: filepath.Join(root, "etc/panel/security-apps"), StateDir: filepath.Join(root, "state")})
	for _, n := range []string{s.Config.SecurityDir, s.Config.StateDir, filepath.Join(root, "proc/sys/kernel/random")} {
		if e := os.MkdirAll(n, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(root, "proc/sys/kernel/random/boot_id"), []byte("11111111-2222-3333-4444-555555555555\n"), 0600); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(s.Config.StateDir, intrusionFactoryRetiredDirectory, "original-unknown")
	if e := os.MkdirAll(filepath.Join(dir, "empty"), 0700); e != nil {
		t.Fatal(e)
	}
	name := filepath.Join(dir, "original.json")
	if e := os.WriteFile(name, []byte("{retained unknown source bytes; never native authority"), 0600); e != nil {
		t.Fatal(e)
	}
	return s, name
}

func TestSystemIntrusionHistoryCapturesFilesEmptyDirectoriesAndAbsence(t *testing.T) {
	s, name := systemIntrusionHistoryFixture(t)
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	a, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil || a.History == nil || len(a.Sources) != 1 {
		t.Fatal(a, e)
	}
	key := "state/" + intrusionFactoryRetiredDirectory + "/original-unknown/original.json"
	if a.History.Pins[key].SHA256 != hardeningJournalDigest([]byte("{retained unknown source bytes; never native authority")) || a.Sources[0].path != name || a.Sources[0].archive != systemIntrusionHistoryPrefix+key {
		t.Fatal(a)
	}
	if !a.History.Pins["state/"+intrusionFactoryRetiredDirectory+"/original-unknown/empty/"].Exists || a.History.Pins["state/"+intrusionMigrationWorkerDirectory+"/"].Exists {
		t.Fatal("empty/missing directories lost")
	}
	b, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil || !sameSystemIntrusionHistory(a, b) || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("read refreshed source identity", e)
	}
	if e = os.WriteFile(name, []byte("new bytes"), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil || sameSystemIntrusionHistory(a, c) {
		t.Fatal("changed source not detected", e)
	}
}

func TestSystemIntrusionHistoryRejectsUnsafeSource(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "FIFO", "public-file", "public-dir", "missing-behind-parent-link", "directory-overflow"} {
		t.Run(kind, func(t *testing.T) {
			s, name := systemIntrusionHistoryFixture(t)
			switch kind {
			case "symlink":
				os.Remove(name)
				if e := os.Symlink("missing", name); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(name, name+".linked"); e != nil {
					t.Fatal(e)
				}
			case "FIFO":
				os.Remove(name)
				if e := unix.Mkfifo(name, 0600); e != nil {
					t.Fatal(e)
				}
			case "public-file":
				if e := os.Chmod(name, 0644); e != nil {
					t.Fatal(e)
				}
			case "public-dir":
				if e := os.Chmod(filepath.Dir(name), 0755); e != nil {
					t.Fatal(e)
				}
			case "missing-behind-parent-link":
				s.Config.SecurityDir = filepath.Join(s.Config.SystemRoot, "linked/missing")
				if e := os.Symlink(s.Config.SystemRoot, filepath.Join(s.Config.SystemRoot, "linked")); e != nil {
					t.Fatal(e)
				}
			case "directory-overflow":
				for i := 0; i < 129; i++ {
					if e := os.WriteFile(filepath.Join(filepath.Dir(name), fmt.Sprintf("f%03d", i)), nil, 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if _, e := s.captureSystemIntrusionHistory(context.Background()); e == nil {
				t.Fatal("unsafe source admitted")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("unsafe source repaired or removed")
			}
		})
	}
}

func TestSystemIntrusionHistoryRejectsExistingMountCrossing(t *testing.T) {
	r, e := os.OpenRoot("/")
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	f, e := openSystemIntrusionHistoryNode(r, "proc")
	if f != nil {
		f.Close()
	}
	if e != unix.EXDEV {
		t.Fatal("fixed NO_XDEV did not reject existing proc mount", e)
	}
}

func TestSystemIntrusionHistoryPreservesUnknownPendingAndEmptyLockInertly(t *testing.T) {
	s, _ := systemIntrusionHistoryFixture(t)
	for n, b := range map[string][]byte{intrusionPendingName: []byte("{unknown partial original"), intrusionMutationLockName: nil} {
		if e := os.WriteFile(filepath.Join(s.Config.SecurityDir, n), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	h, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	files := map[string][]byte{}
	modes := map[string]uint32{}
	for _, source := range h.Sources {
		b, e := os.ReadFile(source.path)
		if e != nil {
			t.Fatal(e)
		}
		files[source.archive] = b
		modes[source.archive] = 0600
	}
	if e = validateSystemIntrusionHistory(h.History, files, modes); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{intrusionPendingName, intrusionMutationLockName} {
		if !h.History.Pins["security/"+n].Exists {
			t.Fatal("original root file omitted", n)
		}
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("partial original repaired or lock changed")
	}
}

func TestSystemIntrusionHistoryArchiveAndInertEvidenceRoundTrip(t *testing.T) {
	s, _ := systemIntrusionHistoryFixture(t)
	if e := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionMutationLockName), nil, 0600); e != nil {
		t.Fatal(e)
	}
	script := filepath.Join(s.Config.StateDir, intrusionFactoryRetiredDirectory, "original-unknown/original.py")
	if e := os.WriteFile(script, []byte("raise SystemExit('inert fixture only')\n"), 0500); e != nil {
		t.Fatal(e)
	}

	v := recoveryTestSnapshot(t, "")
	key := bytes.Repeat([]byte{42}, 32)
	v.files["var/lib/panel/credential-key"] = key
	sources := []systemSource{}
	for _, n := range []string{"panel.db", "credential-key"} {
		f := filepath.Join(s.Config.SystemRoot, n)
		if e := os.WriteFile(f, v.files["var/lib/panel/"+n], 0600); e != nil {
			t.Fatal(e)
		}
		sources = append(sources, systemSource{"var/lib/panel/" + n, f})
	}
	h, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	sources, e = appendSystemIntrusionHistorySources(sources, h)
	if e != nil {
		t.Fatal(e)
	}
	capture := func([]systemServiceSpec) (systemServiceObservation, error) {
		return serviceTestObservation(t, map[string][]byte{}), nil
	}
	plain, m, e := makeSystemArchiveWithIntrusionHistory(sources, 52, h.History, capture)
	if e != nil || m.IntrusionHistory == nil || m.Format != "panel-backup-v2" {
		t.Fatal(e)
	}
	cipher, e := encryptSystemBundle(plain, restoreTestPass)
	if e != nil {
		t.Fatal(e)
	}
	verified, e := verifySystemBundle(cipher, restoreTestPass)
	if e != nil || !reflect.DeepEqual(verified.manifest.IntrusionHistory, h.History) {
		t.Fatal("authenticated origin lost", e)
	}
	modes := map[string]uint32{}
	for _, entry := range verified.manifest.Entries {
		modes[entry.Path] = entry.Mode
	}
	bad := verified.manifest
	bad.Format = "panel-backup-v1"
	if e := validateSystemBackupManifest(bad, verified.files, modes); e == nil {
		t.Fatal("v2 history mislabeled legacy v1")
	}
	bad = verified.manifest
	bad.IntrusionHistory = nil
	if e := validateSystemBackupManifest(bad, verified.files, modes); e == nil {
		t.Fatal("v2 missing required history accepted")
	}
	files, manifest, e := buildRecoveryEvidencePlan(context.Background(), verified)
	if e != nil || len(files) != len(h.Sources)+1 {
		t.Fatal("inert plan", len(files), e)
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	base, _ := backupRecoveryDirectory(t)
	if e = publishRecoveryEvidence(context.Background(), base, files, manifest); e != nil {
		t.Fatal(e)
	}
	if e = verifyRecoveryEvidenceFiles(context.Background(), base, files, manifest); e != nil {
		t.Fatal(e)
	}
	for name, data := range files {
		p := filepath.Join(base, name)
		b, e := os.ReadFile(p)
		info, se := os.Lstat(p)
		if e != nil || se != nil || !bytes.Equal(b, data) || info.Mode().Perm() != 0600 {
			t.Fatal("history not private/inert", name, e, se)
		}
	}
	index := files[systemIntrusionHistoryPrefix+"source-index.json"]
	var origin systemIntrusionHistory
	if json.Unmarshal(index, &origin) != nil || !reflect.DeepEqual(&origin, h.History) {
		t.Fatal("empty directories or old boot provenance lost")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("evidence applied live source configuration")
	}
	if e = publishRecoveryEvidence(context.Background(), base, files, manifest); e != nil {
		t.Fatal("read-only replay", e)
	}
}

func TestSystemIntrusionHistoryPortableManifestRejectsMixedOrMissingInputs(t *testing.T) {
	s, _ := systemIntrusionHistoryFixture(t)
	snap, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(snap.Sources[0].path)
	if e != nil {
		t.Fatal(e)
	}
	key := strings.TrimPrefix(snap.Sources[0].archive, systemIntrusionHistoryPrefix)
	for _, kind := range []string{"valid", "missing-index", "wrong-scope", "missing-root", "missing-file", "extra-file", "wrong-digest", "wrong-mode", "missing-parent", "unknown-root", "outside-key"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(snap.History)
			var h systemIntrusionHistory
			json.Unmarshal(raw, &h)
			ptr := &h
			files := map[string][]byte{snap.Sources[0].archive: data}
			modes := map[string]uint32{snap.Sources[0].archive: 0600}
			switch kind {
			case "missing-index":
				ptr = nil
			case "wrong-scope":
				h.Scope = "live-authority"
			case "missing-root":
				delete(h.Pins, "security/"+intrusionJournalDirectory+"/")
			case "missing-file":
				delete(files, snap.Sources[0].archive)
			case "extra-file":
				files[systemIntrusionHistoryPrefix+"state/"+intrusionFactoryRetiredDirectory+"/extra"] = data
			case "wrong-digest":
				p := h.Pins[key]
				p.SHA256 = strings.Repeat("a", 64)
				h.Pins[key] = p
			case "wrong-mode":
				modes[snap.Sources[0].archive] = 0700
			case "missing-parent":
				delete(h.Pins, filepath.ToSlash(filepath.Dir(key))+"/")
			case "unknown-root":
				h.Pins["state/foreign/"] = intrusionRejoinPin{Label: "state/foreign/"}
			case "outside-key":
				h.Pins["../escape"] = intrusionRejoinPin{Label: "../escape"}
			}
			if e := validateSystemIntrusionHistory(ptr, files, modes); (e == nil) != (kind == "valid") {
				t.Fatal(kind, e)
			}
		})
	}
}

func TestSystemIntrusionHistoryNamespaceConflictAndLegacyCompatibility(t *testing.T) {
	sources, _ := systemCreationSources(t)
	if e := validateSystemIntrusionHistory(nil, map[string][]byte{"etc/panel/old.conf": []byte("old")}, nil); e != nil {
		t.Fatal("old format changed", e)
	}
	m := systemBackupManifest{Format: "panel-backup-v1"}
	raw, _ := json.Marshal(m)
	if bytes.Contains(raw, []byte("intrusion_history")) {
		t.Fatal("nil history changed legacy wire")
	}
	s, _ := systemIntrusionHistoryFixture(t)
	h, e := s.captureSystemIntrusionHistory(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	conflict := append(slicesCloneSystemSources(sources), systemSource{systemIntrusionHistoryPrefix + "source-index.json", sources[0].path})
	if _, e = appendSystemIntrusionHistorySources(conflict, h); e == nil {
		t.Fatal("reserved namespace overwritten")
	}
	missing := append(slicesCloneSystemSources(sources), systemSource{"etc/panel/security-apps/" + intrusionJournalDirectory + "/missing.json", sources[0].path})
	if _, e = appendSystemIntrusionHistorySources(missing, h); e == nil {
		t.Fatal("collected history silently omitted")
	}
}

func slicesCloneSystemSources(in []systemSource) []systemSource {
	return append([]systemSource{}, in...)
}

func TestRecoveryAnonymousFilePublicationWithoutDACReadSearch(t *testing.T) {
	// Prove the capability boundary directly. The old syscall's result can
	// differ between kernels even with the same actual capability mask.
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	caps := [2]unix.CapUserData{}
	if err := unix.Capget(&header, &caps[0]); err != nil || caps[0].Effective&(1<<unix.CAP_DAC_READ_SEARCH) != 0 || caps[0].Permitted&(1<<unix.CAP_DAC_READ_SEARCH) != 0 {
		t.Fatal("test requires actual absence of DAC_READ_SEARCH", caps, err)
	}
	base, dir := backupRecoveryDirectory(t)
	fd, e := unix.Openat(int(dir.Fd()), ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_CLOEXEC, 0600)
	if e != nil {
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(fd), "owned-anonymous-proof")
	defer f.Close()
	if _, e = f.Write([]byte("owned proof")); e != nil {
		t.Fatal(e)
	}
	old := unix.Linkat(fd, "", int(dir.Fd()), "old-empty-path", unix.AT_EMPTY_PATH)
	t.Logf("original AT_EMPTY_PATH result: %v", old)
	if old == nil {
		before, statErr := f.Stat()
		linked, linkErr := os.Stat(filepath.Join(base, "old-empty-path"))
		if statErr != nil || linkErr != nil || !os.SameFile(before, linked) {
			t.Fatal("old syscall did not link this held inode", statErr, linkErr)
		}
	} else if _, e = os.Lstat(filepath.Join(base, "old-empty-path")); !os.IsNotExist(e) {
		t.Fatal("failed old syscall unexpectedly published", e)
	}
	if e = unix.Linkat(unix.AT_FDCWD, "/proc/self/fd/"+fmt.Sprint(fd), int(dir.Fd()), "own-fd", unix.AT_SYMLINK_FOLLOW); e != nil {
		t.Fatal(e)
	}
	before, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	after, e := os.Stat(filepath.Join(base, "own-fd"))
	if e != nil || !os.SameFile(before, after) {
		t.Fatal("proc-fd link was not our original inode", e)
	}
	t.Log("single own-fd link published the exact original inode without added capabilities")
}
