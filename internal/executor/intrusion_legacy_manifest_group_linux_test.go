//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"local/panel/internal/core"
)

// Runs as the fixed helper's root:root identity. Only the fixture setup needs
// CHOWN. The reader never changes the old record's ownership or permissions.
func TestIntrusionMigrationReadsOwnedLegacyPanelGroupManifest(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires original root:root helper identity")
	}
	group, err := user.LookupGroup("panel")
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid <= 0 {
		t.Fatal("invalid fixed panel group", err)
	}
	for _, version := range []string{"1.0", "1.0.0", "1.1"} {
		t.Run(version, func(t *testing.T) {
			s, _, _ := intrusionRuntimeFixture(t)
			manifest := softwareManifest{ID: "intrusion-prevention", Version: version, InstalledAt: core.Now(), Settings: map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 60}}
			if version == "1.1" {
				manifest.Previous = map[string]string{"jail_file": intrusionLegacyJailFile}
			}
			path := s.softwareManifestPath("intrusion-prevention")
			raw, _ := json.MarshalIndent(manifest, "", "  ")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(path, 0, gid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if hardeningManifestRecordInfo(before) {
				t.Fatal("shared private reader unexpectedly accepted other primary group")
			}
			files, err := s.intrusionJournalCurrentFiles()
			if err != nil {
				t.Fatal("fixed helper cannot read original supported legacy record", err)
			}
			if len(files) != 3 || !files[1].existed || files[1].mode != 0640 || files[1].owner == nil || files[1].owner.GID != uint32(gid) || !bytes.Equal(files[1].data, raw) {
				t.Fatal("legacy image not preserved", files)
			}
			after, err := os.Lstat(path)
			if err != nil || !intrusionUpgradeSame(before, after) {
				t.Fatal("reader changed original record", err)
			}
			again, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("reader changed original bytes", err)
			}
		})
	}
}

func TestIntrusionLegacyGroupReaderRejectsOtherPrivateScopes(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires fixed root helper identity")
	}
	g, e := user.LookupGroup("panel")
	if e != nil {
		t.Fatal(e)
	}
	gid, e := strconv.Atoi(g.Gid)
	if e != nil || gid <= 0 {
		t.Fatal(e)
	}
	for _, kind := range []string{"other-group", "public", "foreign-owner", "hardlink", "symlink", "fifo", "new-version", "invalid-settings", "other-policy"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := intrusionRuntimeFixture(t)
			path := s.softwareManifestPath("intrusion-prevention")
			if err := os.Chown(path, 0, gid); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0640); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "other-group":
				if err := os.Chown(path, 0, gid+1); err != nil {
					t.Fatal(err)
				}
			case "public":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				if err := os.Chown(path, 65534, gid); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(s.Config.SecurityDir, "foreign-link")); err != nil {
					t.Fatal(err)
				}
			case "symlink", "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if kind == "symlink" {
					if err := os.Symlink("absent-original", path); err != nil {
						t.Fatal(err)
					}
				} else if err := syscall.Mkfifo(path, 0640); err != nil {
					t.Fatal(err)
				}
			case "new-version", "invalid-settings":
				m := softwareManifest{ID: "intrusion-prevention", Version: "1.0", InstalledAt: core.Now(), Settings: map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 60}}
				if kind == "new-version" {
					m.Version = core.IntrusionAppVersion
				} else {
					m.Settings["max_retry"] = "unknown"
				}
				raw, _ := json.Marshal(m)
				if err := os.WriteFile(path, raw, 0640); err != nil {
					t.Fatal(err)
				}
			case "other-policy":
				p := filepath.Join(s.Config.SecurityDir, intrusionPolicyName)
				if err := os.WriteFile(p, []byte("{}"), 0640); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(p, 0, gid); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.intrusionJournalCurrentFiles(); err == nil {
				t.Fatal("untrusted scope accepted", kind)
			}
		})
	}
}

func TestOwnedIntrusionMigrationLegacyManifestProfile(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M636_PROFILE") != "fixed-original-profile-private-manifest" {
		t.Skip("owned exact helper profile only")
	}
	host, e := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || host != "lima-panel-candidate-m554-debian12" || be != nil || strings.TrimSpace(string(boot)) != os.Getenv("PANEL_OWNED_M632_BOOT") || os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("wrong owned identity")
	}
	g, e := user.LookupGroup("panel")
	if e != nil {
		t.Fatal(e)
	}
	gid, e := strconv.Atoi(g.Gid)
	if e != nil || gid <= 0 {
		t.Fatal(e)
	}
	path := "/etc/panel/security-apps/intrusion-prevention.json"
	before, e := os.Lstat(path)
	if e != nil || hardeningManifestRecordInfo(before) {
		t.Fatal("expected other-group legacy private image", e)
	}
	s := New(Config{StateDir: "/var/lib/panel-executor", Run: func(_ context.Context, _ string, _ ...string) (string, error) {
		t.Fatal("reader dispatched a native command")
		return "", nil
	}})
	files, e := s.intrusionJournalCurrentFiles()
	if e != nil || len(files) != 3 || files[1].mode != 0640 || files[1].owner == nil || files[1].owner.GID != uint32(gid) {
		t.Fatal(files, e)
	}
	m, e := intrusionJournalManifest(hardeningJournalFromBackup(files[1]))
	if e != nil || m.Version != "1.0" {
		t.Fatal(m, e)
	}
	after, e := os.Lstat(path)
	if e != nil || !intrusionUpgradeSame(before, after) {
		t.Fatal("actual private input changed", e)
	}
	t.Logf("fixed root:root helper profile read original root:panel 0640 legacy image, owner=%+v, raw SHA=%s", *files[1].owner, hardeningJournalDigest(files[1].data))
}
