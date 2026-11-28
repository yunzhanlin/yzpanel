//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// These are original read-only private Debian12 packets, not a fabricated
// installed product response. They contain stock configuration, no credentials.
//
//go:embed testdata/intrusion-legacy-action-debian12.json
var intrusionLegacyNativePacket []byte

//go:embed testdata/intrusion-legacy-dump-debian12.json
var intrusionLegacyNativeDump []byte

func intrusionBackendFixture(t *testing.T) (*Service, intrusionBackendPlan) {
	t.Helper()
	s, base := intrusionTreeFixture(t)
	if err := os.Remove(filepath.Join(base, "jail.d", intrusionLegacyJailFile)); err != nil {
		t.Fatal(err)
	}
	image := []byte("[sshd]\nbackend = systemd\nport = 2882\n")
	if err := os.WriteFile(filepath.Join(base, "jail.d", intrusionFactoryBaseName), image, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(base, "jail.d", intrusionFactoryBaseName), 0644); err != nil {
		t.Fatal(err)
	}
	tree, err := s.readIntrusionConfigurationTree(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var legacy intrusionLegacyActionObservation
	var dump intrusionEffectiveDump
	if json.Unmarshal(intrusionLegacyNativePacket, &legacy) != nil || json.Unmarshal(intrusionLegacyNativeDump, &dump) != nil || dump.FilterMetadata == nil {
		t.Fatal("actual fixture incomplete")
	}
	journal := ""
	for _, cmd := range dump.Commands {
		if len(cmd) > 3 && cmd[0] == "set" && cmd[1] == "sshd" && cmd[2] == "addjournalmatch" {
			parts := []string{}
			for _, value := range cmd[3:] {
				label, ok := value.(string)
				if !ok {
					t.Fatal("actual journal fixture type")
				}
				parts = append(parts, label)
			}
			journal = strings.Join(parts, " ")
		}
	}
	ob := intrusionBackendObservation{Legacy: legacy, Timing: intrusionLiveBanWire{Format: 1, PID: legacy.PID, ProcessStart: legacy.ProcessStart, Version: legacy.Version, Bans: []string{}}, SSHPorts: []int{2882}, Settings: map[string]int{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 10}, MaxMatches: 5, JournalMatch: journal, FilterMetadata: *dump.FilterMetadata, Configuration: tree, FactoryFile: hardeningJournalFile{Exists: true, Mode: 0644, Owner: &fileOwner{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, Data: image}, ManagedFiles: make([]hardeningJournalFile, 3), EffectiveDump: bytes.Clone(intrusionLegacyNativeDump)}
	p := intrusionBackendPlan{Format: 1, ID: strings.Repeat("a", 32), StartedAt: "2026-11-05T00:00:00Z", BootID: "85bf00d0-f2cb-4233-aa9b-4a0438efec02", Observation: ob}
	p, err = intrusionBackendPlanDerive(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func TestIntrusionBackendPlanDerivesFixedImagesAndRejectsForeignEvidence(t *testing.T) {
	_, p := intrusionBackendFixture(t)
	raw, err := intrusionJournalEncode(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionBackendPlanDecode(raw, p.ID); err != nil {
		t.Fatal(err)
	}
	if p.MutationAuthorized || !strings.Contains(string(p.TargetFactoryFile.Data), "banaction = nftables\n") || p.TargetPolicy.Action != "nftables" || p.TargetPolicy.MaxMatches != 5 {
		t.Fatal("fixed comparison target missing")
	}
	for name, change := range map[string]func(*intrusionBackendPlan){
		"authorization": func(p *intrusionBackendPlan) { p.MutationAuthorized = true },
		"foreign-id":    func(p *intrusionBackendPlan) { p.ID = "../escape" },
		"wrong-process": func(p *intrusionBackendPlan) { p.Observation.Timing.ProcessStart += "0" },
		"mixed-actions": func(p *intrusionBackendPlan) {
			p.Observation.Legacy.Actions = append(p.Observation.Legacy.Actions, "nftables")
		},
		"wrong-ssh": func(p *intrusionBackendPlan) { p.Observation.SSHPorts = []int{22} },
		"foreign-base": func(p *intrusionBackendPlan) {
			p.Observation.FactoryFile.Data = append(p.Observation.FactoryFile.Data, []byte("# third state\n")...)
		},
		"installed":        func(p *intrusionBackendPlan) { p.Observation.ManagedFiles[1] = p.Observation.FactoryFile },
		"partial-tree":     func(p *intrusionBackendPlan) { delete(p.Observation.Configuration.Entries, "jail.d") },
		"unknown-metadata": func(p *intrusionBackendPlan) { p.Observation.FilterMetadata.Format = 0 },
		"limits":           func(p *intrusionBackendPlan) { p.Observation.Settings["max_retry"] = 6 },
		"different-target": func(p *intrusionBackendPlan) { p.TargetPolicy.Ports = []int{22} },
		"target-command":   func(p *intrusionBackendPlan) { p.TargetFactoryFile.Data = []byte("custom command") },
		"projection":       func(p *intrusionBackendPlan) { p.DiskProjectionSHA256 = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			var changed intrusionBackendPlan
			if json.Unmarshal(raw, &changed) != nil {
				t.Fatal("fixture clone")
			}
			change(&changed)
			bad, _ := intrusionJournalEncode(changed)
			before := bytes.Clone(bad)
			if _, err := intrusionBackendPlanDecode(bad, p.ID); err == nil {
				t.Fatal("unbound plan accepted")
			}
			if !bytes.Equal(before, bad) {
				t.Fatal("input repaired")
			}
		})
	}
}

func TestIntrusionBackendPlanStoreIsImmutableAndPartialEvidenceBlocks(t *testing.T) {
	s, p := intrusionBackendFixture(t)
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	raw, err := s.intrusionBackendPlanStore(lock, p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Config.SecurityDir, intrusionBackendPlanDirectory, p.ID+".json")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.intrusionBackendPlanStore(lock, p)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("immutable original refreshed")
	}
	changed := p
	changed.StartedAt = "2026-11-05T00:00:01Z"
	if _, err = s.intrusionBackendPlanStore(lock, changed); err == nil {
		t.Fatal("same job rebound")
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("old plan re-sampled")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, p.ID)
	got, gotRaw, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil || !reflect.DeepEqual(got, p) || !bytes.Equal(gotRaw, raw) {
		t.Fatal("original read did not preserve bytes", err)
	}
	partial := filepath.Join(filepath.Dir(path), strings.Repeat("b", 32)+".json")
	if err = os.WriteFile(partial, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.intrusionBackendPlanRead(p.ID); err == nil {
		t.Fatal("partial evidence ignored")
	}
	if b, err := os.ReadFile(partial); err != nil || string(b) != "{" {
		t.Fatal("partial evidence repaired or removed")
	}
}

func TestOwnedM487Debian12BackendPlanPreparation(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M487_PLAN") != "debian12-private-original-backend-plan" {
		t.Skip("explicit owned Debian12 durable preparation only")
	}
	base := "/var/lib/panel-m399-qa/m487-native-plan-v1"
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("owned source not verified")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("namespace not independently bound")
		}
	}
	pid := os.Getenv("PANEL_OWNED_M486_F2B_PID")
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		if name != "/usr/sbin/sshd" && name != "/usr/bin/ss" && name != "/usr/bin/python3" {
			t.Fatal("unexpected preparation command", name)
		}
		return run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 50*time.Second)
	defer cancel()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	p, raw, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal("actual original preparation failed", err)
	}
	if p.MutationAuthorized || len(p.Observation.Timing.Bans) != 1 || p.Observation.Legacy.PID != pid || p.Observation.Legacy.ProcessStart != os.Getenv("PANEL_OWNED_M486_F2B_START") {
		t.Fatal("actual observation missing")
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("original plan attempted re-sampling")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	_, again, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("original plan not reused", err)
	}
	if _, _, err = s.intrusionJournalPending(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("observation plan became mutation guard", err)
	}
	proof := map[string]any{"passed": true, "original_internal_job": p.ID, "plan_SHA256": hardeningJournalDigest(raw), "plan_bytes": len(raw), "original_reused_without_observation": true, "configuration_entries": len(p.Observation.Configuration.Entries), "live_ban_count": len(p.Observation.Timing.Bans), "declared_private_systemctl_PID_adapter": true, "normal_installed_acceptance": false, "mutation_authorized": false}
	encoded, _ := json.MarshalIndent(proof, "", "  ")
	if err = os.WriteFile(filepath.Join(base, "native-go-result.json"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
