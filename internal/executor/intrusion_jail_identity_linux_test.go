//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// These are explicit private fixtures, not claims about an installed daemon.
func intrusionCurrent11Plan(t *testing.T, p *intrusionJournalPlan, name string) {
	t.Helper()
	m, err := intrusionJournalManifest(p.Files[1].Before)
	if err != nil {
		t.Fatal(err)
	}
	m.Version = "1.1"
	m.Previous = map[string]string{"jail_file": name}
	p.Format = 2
	p.JailName = name
	p.Files[0].Before.Data = []byte(renderIntrusion(m.Settings, p.BeforePolicy.Ports))
	p.Files[1].Before.Data, err = intrusionJournalEncode(m)
	if err != nil {
		t.Fatal(err)
	}
	entry := p.ConfigurationBefore.Entries["jail.d/"+intrusionLegacyJailFile]
	delete(p.ConfigurationBefore.Entries, "jail.d/"+intrusionLegacyJailFile)
	p.ConfigurationBefore.Bytes -= entry.Size
	entry.Size = int64(len(p.Files[0].Before.Data))
	entry.SHA256 = core.Hash(string(p.Files[0].Before.Data))
	p.ConfigurationBefore.Bytes += entry.Size
	p.ConfigurationBefore.Entries["jail.d/"+name] = entry
}

func intrusionCurrent11Setup(t *testing.T, name string) func(*Service, *intrusionJournalPlan) {
	t.Helper()
	return func(s *Service, p *intrusionJournalPlan) {
		intrusionCurrent11Plan(t, p, name)
		if name != intrusionLegacyJailFile {
			if err := os.Rename(s.intrusionJailPath(intrusionLegacyJailFile), s.intrusionJailPath(name)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(s.intrusionJailPath(name), p.Files[0].Before.Data, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.softwareManifestPath("intrusion-prevention"), p.Files[1].Before.Data, 0600); err != nil {
			t.Fatal(err)
		}
		var err error
		p.ConfigurationBefore, err = s.readIntrusionConfigurationTree(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntrusionCurrent11MigrationSealsBothKnownJailIdentities(t *testing.T) {
	for _, name := range []string{intrusionLegacyJailFile, intrusionJailFile} {
		t.Run(name, func(t *testing.T) {
			p := intrusionJournalFixture(t)
			intrusionCurrent11Plan(t, &p, name)
			before := bytes.Clone(p.Files[1].Before.Data)
			got, err := intrusionJournalDerive(p)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := intrusionJournalEncode(got)
			decoded, err := intrusionJournalDecode(raw)
			if err != nil {
				t.Fatal(err)
			}
			m, err := intrusionJournalManifest(decoded.Files[1].After)
			if err != nil {
				t.Fatal(err)
			}
			if m.Version != intrusionTransactionVersion || m.Previous["jail_file"] != name || m.InstalledAt != "2026-10-01T00:00:00Z" || !bytes.Equal(before, decoded.Files[1].Before.Data) {
				t.Fatal("identity/time/original bytes not retained", m)
			}
			if selected, err := intrusionJournalJailName(decoded); err != nil || selected != name {
				t.Fatal(selected, err)
			}
			if !reflect.DeepEqual(decoded.TargetSettings, p.TargetSettings) {
				t.Fatal("update changed limits")
			}
		})
	}
}

func TestIntrusionFormat1AuthorityRemainsCanonicalAndCannotGainJailSelector(t *testing.T) {
	p := intrusionJournalFixture(t)
	raw, _ := intrusionJournalEncode(p)
	if bytes.Contains(raw, []byte("jail_name")) {
		t.Fatal("old canonical bytes changed")
	}
	decoded, err := intrusionJournalDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := intrusionJournalEncode(decoded)
	if !bytes.Equal(raw, again) {
		t.Fatal("old record rewritten")
	}
	p.JailName = intrusionLegacyJailFile
	if intrusionJournalValidate(p) == nil {
		t.Fatal("new selector reinterpreted old format")
	}
	for _, name := range []string{"", "../zz-panel-intrusion.local", "/etc/ssh/sshd_config", "other.local", "ZZ-panel-intrusion.local"} {
		p = intrusionJournalFixture(t)
		p.Format = 2
		p.JailName = name
		if intrusionJournalValidate(p) == nil {
			t.Fatal("unknown selector accepted", name)
		}
	}
}

func TestIntrusionCurrent11MigrationRefusesConflictsAndUnregisteredChanges(t *testing.T) {
	for label, change := range map[string]func(*intrusionJournalPlan){
		"other-selected":   func(p *intrusionJournalPlan) { p.JailName = intrusionLegacyJailFile },
		"missing-selector": func(p *intrusionJournalPlan) { p.JailName = "" },
		"foreign-bytes": func(p *intrusionJournalPlan) {
			p.Files[0].Before.Data = append(p.Files[0].Before.Data, []byte("# manual\n")...)
		},
		"configure-upgrade": func(p *intrusionJournalPlan) { p.Action = "configure" },
		"second-owned-name": func(p *intrusionJournalPlan) {
			entry := p.ConfigurationBefore.Entries["jail.d/"+intrusionJailFile]
			entry.Inode++
			p.ConfigurationBefore.Entries["jail.d/"+intrusionLegacyJailFile] = entry
			p.ConfigurationBefore.Bytes += entry.Size
		},
		"unexpected-policy": func(p *intrusionJournalPlan) { p.Files[2].Before = p.Files[1].Before },
		"unknown-manifest-key": func(p *intrusionJournalPlan) {
			m, _ := intrusionJournalManifest(p.Files[1].Before)
			m.Previous["outside"] = "/etc/shadow"
			p.Files[1].Before.Data, _ = intrusionJournalEncode(m)
		},
		"legacy-missing-binding": func(p *intrusionJournalPlan) {
			m, _ := intrusionJournalManifest(p.Files[1].Before)
			m.Previous = nil
			p.Files[1].Before.Data, _ = intrusionJournalEncode(m)
		},
	} {
		t.Run(label, func(t *testing.T) {
			p := intrusionJournalFixture(t)
			intrusionCurrent11Plan(t, &p, intrusionJailFile)
			p, err := intrusionJournalDerive(p)
			if err != nil {
				t.Fatal(err)
			}
			change(&p)
			before, _ := intrusionJournalEncode(p)
			if intrusionJournalValidate(p) == nil {
				t.Fatal("conflicting authority admitted")
			}
			after, _ := intrusionJournalEncode(p)
			if !bytes.Equal(before, after) {
				t.Fatal("rejected record repaired")
			}
		})
	}
}

func TestIntrusionCurrent11OriginalUpdateCommitsAndReentryDoesNotReplay(t *testing.T) {
	for _, name := range []string{intrusionLegacyJailFile, intrusionJailFile} {
		t.Run(name, func(t *testing.T) {
			s, lock, p, raw, d, _ := intrusionAdvanceFixtureWithSetup(t, intrusionCurrent11Setup(t, name))
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, p.ID)
			if err := s.intrusionJournalAdvance(ctx, lock, p, raw, "committed", ""); err != nil {
				t.Fatal(err)
			}
			lock.Close()
			compatibility, err := s.lockSecurityRecovery(true)
			if err != nil {
				t.Fatal(err)
			}
			compatibility.close()
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			counts := []int{len(d.Scalars), len(d.Templates), d.Checks, d.Applies}
			if err := s.applyIntrusionOperation(ctx, map[string]any{}, "update", func(string) {}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) || !reflect.DeepEqual(counts, []int{len(d.Scalars), len(d.Templates), d.Checks, d.Applies}) {
				t.Fatal("original committed request replayed")
			}
			other := intrusionJailFile
			if name == other {
				other = intrusionLegacyJailFile
			}
			if _, err := os.Lstat(s.intrusionJailPath(other)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("renamed or created second Jail", err)
			}
			files, err := s.intrusionJournalCurrentFiles()
			if err != nil || files[0].path != s.intrusionJailPath(name) {
				t.Fatal("new manifest lost original identity", err)
			}
		})
	}
}

func TestIntrusionCurrent11PartialFileRecoveryUsesOriginalPlanIdentity(t *testing.T) {
	for _, name := range []string{intrusionLegacyJailFile, intrusionJailFile} {
		t.Run(name, func(t *testing.T) {
			s, lock, p, raw, d, _ := intrusionAdvanceFixtureWithSetup(t, intrusionCurrent11Setup(t, name))
			ctx := context.Background()
			// Manifest-first models the exact mixed disk window. Recovery's chosen
			// Jail remains sealed even though the current manifest has changed.
			for _, slot := range []int{1, 0, 2} {
				if err := s.intrusionJournalWriteFile(ctx, lock, p, raw, slot, "committed"); err != nil {
					t.Fatal(err)
				}
			}
			files, err := s.intrusionJournalBoundFiles(p)
			if err != nil || files[0].path != s.intrusionJailPath(name) {
				t.Fatal(err)
			}
			lock.Close()
			if err := s.recoverIntrusionOperation(context.WithValue(ctx, intrusionJobContextKey{}, core.ID()), map[string]any{"transaction_id": p.ID, "plan_sha256": hardeningJournalDigest(raw)}, func(string) {}); err != nil {
				t.Fatal(err)
			}
			files, err = s.intrusionJournalCurrentFiles()
			if err != nil {
				t.Fatal(err)
			}
			for i, file := range files {
				if !hardeningBackupSame(file, p.Files[i].Before.backup(file.path)) {
					t.Fatal("original file not restored", i)
				}
			}
			if len(d.Scalars) != 0 || len(d.Templates) != 0 || d.Applies != 0 {
				t.Fatal("before-state daemon or kernel replayed")
			}
		})
	}
}

func TestIntrusionCurrent11ForeignManifestNeverRedirectsBoundWriter(t *testing.T) {
	s, lock, p, raw, _, _ := intrusionAdvanceFixtureWithSetup(t, intrusionCurrent11Setup(t, intrusionJailFile))
	m, _ := intrusionJournalManifest(p.Files[1].Before)
	m.Previous["jail_file"] = intrusionLegacyJailFile
	changed, _ := intrusionJournalEncode(m)
	path := s.softwareManifestPath("intrusion-prevention")
	if err := os.WriteFile(path, changed, 0600); err != nil {
		t.Fatal(err)
	}
	files, err := s.intrusionJournalBoundFiles(p)
	if err != nil || files[0].path != s.intrusionJailPath(intrusionJailFile) {
		t.Fatal("read followed changed selector", err)
	}
	before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
	if err := s.intrusionJournalWriteFile(context.Background(), lock, p, raw, 0, "committed"); err == nil {
		t.Fatal("foreign selector granted authority")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
		t.Fatal("rejected writer mutated files")
	}
}

func TestIntrusionCurrent11SecondNameObjectsBlockWithoutRepair(t *testing.T) {
	for _, kind := range []string{"file", "directory", "dangling", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, p, raw, _, _ := intrusionAdvanceFixtureWithSetup(t, intrusionCurrent11Setup(t, intrusionJailFile))
			other := s.intrusionJailPath(intrusionLegacyJailFile)
			switch kind {
			case "file":
				if err := os.WriteFile(other, []byte("foreign\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
			case "dangling":
				if err := os.Symlink(filepath.Join(filepath.Dir(other), "missing"), other); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(other, 0600); err != nil {
					t.Fatal(err)
				}
			}
			info, err := os.Lstat(other)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.intrusionJournalWriteFile(context.Background(), lock, p, raw, 0, "committed"); err == nil {
				t.Fatal("second identity ignored")
			}
			after, err := os.Lstat(other)
			if err != nil || !os.SameFile(info, after) || info.Mode() != after.Mode() {
				t.Fatal("foreign object repaired", err)
			}
		})
	}
}

func TestIntrusionCurrent11RemovalReplicaOmitsOnlySelectedKnownName(t *testing.T) {
	s, lock, _, _ := intrusionRemovalCopyFixture(t)
	if err := os.Rename(s.intrusionJailPath(intrusionLegacyJailFile), s.intrusionJailPath(intrusionJailFile)); err != nil {
		t.Fatal(err)
	}
	before, err := s.readIntrusionConfigurationTree(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	jail, err := s.intrusionConfigObservationAt(intrusionJailFile)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := s.newIntrusionRemovalCopyAt(context.Background(), lock, before, hardeningJournalFromBackup(jail), intrusionJailFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copy.root.Lstat("jail.d/" + intrusionJailFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("selected owned file copied", err)
	}
	if err := s.closeIntrusionRemovalCopy(context.Background(), lock, copy); err != nil {
		t.Fatal(err)
	}
	after, err := s.readIntrusionConfigurationTree(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("source tree changed", err)
	}
}

func TestIntrusionCurrent11NormalControllerPreparesBoundPlanAndKeepsLiveLimits(t *testing.T) {
	for _, name := range []string{intrusionLegacyJailFile, intrusionJailFile} {
		t.Run(name, func(t *testing.T) {
			s, lock, p, _, d, answers := intrusionAdvanceFixtureWithSetup(t, intrusionCurrent11Setup(t, name))
			// Arrange a new normal controller fixture: remove the helper's private
			// prepared-model latch before making any product request. No production
			// operation or successful original job is deleted/replayed by this test.
			if err := os.Remove(filepath.Join(s.Config.SecurityDir, intrusionPendingName)); err != nil {
				t.Fatal(err)
			}
			lock.Close()
			answers["/usr/sbin/sshd -T"] = "port 22\npasswordauthentication no\n"
			answers["/usr/bin/ss -H -ltnp"] = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=663,fd=6))\n"
			job := core.ID()
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, job)
			if err := s.applyIntrusionOperation(ctx, map[string]any{}, "update", func(string) {}); err != nil {
				t.Fatal(err)
			}
			inventory, err := s.intrusionJournalInventoryRead()
			if err != nil {
				t.Fatal(err)
			}
			record, ok := inventory.Records[job]
			if !ok || record.State != "committed" || record.Plan.Format != 2 || record.Plan.JailName != name || !reflect.DeepEqual(record.Plan.TargetPorts, []int{22}) {
				t.Fatal("normal update did not bind observed identity", record, err)
			}
			files, err := s.intrusionJournalCurrentFiles()
			if err != nil || files[0].path != s.intrusionJailPath(name) {
				t.Fatal(err)
			}
			manifest, err := intrusionJournalManifest(hardeningJournalFromBackup(files[1]))
			if err != nil {
				t.Fatal(err)
			}
			old, _ := intrusionJournalManifest(p.Files[1].Before)
			if manifest.InstalledAt != old.InstalledAt || !reflect.DeepEqual(manifest.Settings, old.Settings) || manifest.Previous["jail_file"] != name {
				t.Fatal("old limits/time/identity changed", manifest, old)
			}
			if len(d.Scalars) != 0 || len(d.Templates) != 0 || d.Applies != 0 {
				t.Fatal("unchanged live limits or ports actuated")
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if err := s.applyIntrusionOperation(ctx, map[string]any{}, "update", func(string) {}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("original normal update replay changed state")
			}
		})
	}
}

func TestIntrusionFormat1RecoveryRetainsPreviouslyObservedNonownedSecondName(t *testing.T) {
	s, lock, p, raw, d, _ := intrusionAdvanceFixtureWithSetup(t, func(s *Service, p *intrusionJournalPlan) {
		if err := os.WriteFile(s.intrusionJailPath(intrusionJailFile), []byte("# exact preexisting nonowned fixture\n"), 0644); err != nil {
			t.Fatal(err)
		}
		var err error
		p.ConfigurationBefore, err = s.readIntrusionConfigurationTree(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	})
	if p.Format != 1 {
		t.Fatal("not historical authority")
	}
	before, err := os.ReadFile(s.intrusionJailPath(intrusionJailFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.intrusionJournalObserveFilesAndTree(context.Background(), p, "rolled_back"); err != nil {
		t.Fatal("historical original tree reinterpreted", err)
	}
	if _, err := s.intrusionJournalCurrentFiles(); err == nil {
		t.Fatal("new preparation adopted second identity")
	}
	lock.Close()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
	if err := s.recoverIntrusionOperation(ctx, map[string]any{"transaction_id": p.ID, "plan_sha256": hardeningJournalDigest(raw)}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(s.intrusionJailPath(intrusionJailFile))
	if err != nil || !bytes.Equal(before, after) || len(d.Scalars) != 0 || len(d.Templates) != 0 || d.Applies != 0 {
		t.Fatal("old nonowned file or daemon changed", err)
	}
}
