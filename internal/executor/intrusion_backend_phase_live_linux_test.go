//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type intrusionPhaseFixtureState struct {
	Actions                                intrusionBackendActions
	Timing                                 intrusionLiveBanWire
	Dump, Save4, Save6, Ruleset, Directory []byte
	Calls, Snapshots, Kernels              int
	BeforeActions                          func(int)
	BeforeKernel                           func(int)
	ReadFailure                            bool
}

func intrusionPhaseLiveFixture(t *testing.T, phase string) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	s, lock, g := intrusionBackendGuardFixture(t)
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	return intrusionPhaseUseFixture(t, s, lock, g, raw, phase)
}

func intrusionPhaseUseFixture(t *testing.T, s *Service, lock *os.File, g intrusionBackendGuard, raw []byte, phase string) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState) {
	t.Helper()
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	var nft intrusionActionRecipe
	if json.Unmarshal([]byte(intrusionActionRecipeFixture(t, p.TargetPolicy)), &nft) != nil {
		t.Fatal("target recipe")
	}
	st := &intrusionPhaseFixtureState{Actions: intrusionBackendActions{Format: 1, PID: p.Observation.Legacy.PID, ProcessStart: p.Observation.Legacy.ProcessStart, Version: p.Observation.Legacy.Version, Actions: []string{intrusionLegacyAction, "nftables"}, Recipes: []intrusionActionRecipe{p.Observation.Legacy.Recipe, nft}}, Timing: g.Kernel.CurrentTiming, Dump: bytes.Clone(p.Observation.EffectiveDump), Save4: bytes.Clone(g.Kernel.SaveIPv4), Save6: bytes.Clone(g.Kernel.SaveIPv6), Ruleset: bytes.Clone(g.Kernel.NftRuleset), Directory: bytes.Clone(g.Kernel.NftTables)}
	if phase != "staged" {
		var full, dir map[string][]map[string]any
		json.Unmarshal(g.Kernel.NftRuleset, &full)
		json.Unmarshal(g.Kernel.NftTables, &dir)
		target := intrusionBackendTargetFixture()
		if phase == "retired" || phase == "persisted" {
			full["nftables"] = intrusionBackendRetireNft(t, g.Kernel.NftRuleset)
			st.Save4 = intrusionBackendRetireSave(st.Save4)
			st.Save6 = intrusionBackendRetireSave(st.Save6)
			st.Actions.Actions = []string{"nftables"}
			st.Actions.Recipes = []intrusionActionRecipe{nft}
		}
		full["nftables"] = append(full["nftables"], target...)
		dir["nftables"] = append(dir["nftables"], target[0])
		st.Ruleset = intrusionNftEncode(t, full)
		st.Directory = intrusionNftEncode(t, dir)
	}
	if phase == "persisted" {
		factory := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
		if err = os.WriteFile(factory, p.TargetFactoryFile.Data, 0644); err != nil {
			t.Fatal(err)
		}
		var dump intrusionEffectiveDump
		json.Unmarshal(st.Dump, &dump)
		values, e := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
		if e != nil {
			t.Fatal(e)
		}
		// Use the packaged declaration ordering from a retained real dump,
		// rather than reproducing the plan's own sorted comparison recipe.
		var packaged intrusionEffectiveDump
		if json.Unmarshal(intrusionEffectiveAMDRawFixture, &packaged) != nil {
			t.Fatal("packaged declaration fixture")
		}
		keys := []string{}
		for _, cmd := range packaged.Commands {
			if len(cmd) == 5 && cmd[0] == "multi-set" && cmd[1] == "sshd" && cmd[2] == "action" {
				for _, pair := range cmd[4].([]any) {
					keys = append(keys, pair.([]any)[0].(string))
				}
			}
		}
		if len(keys) != 24 {
			t.Fatal("packaged action property count")
		}
		pairs := []any{}
		for _, k := range keys {
			pairs = append(pairs, []any{k, values[k]})
		}
		for i, c := range dump.Commands {
			if len(c) > 3 && c[1] == "sshd" {
				if c[2] == "addaction" {
					c[3] = "nftables"
				}
				if c[2] == "action" {
					dump.Commands[i] = []any{"multi-set", "sshd", "action", "nftables", pairs}
				}
			}
		}
		st.Dump, _ = json.Marshal(dump)
	}
	meta, _ := json.Marshal(p.Observation.FilterMetadata)
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		st.Calls++
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		switch name {
		case "/usr/bin/systemctl":
			if !slices.Equal(args, []string{"show", "fail2ban.service", "--property=MainPID,ActiveState"}) {
				t.Fatal("unknown systemctl", args)
			}
			return "MainPID=" + p.Observation.Legacy.PID + "\nActiveState=active\n", nil
		case "/usr/sbin/sshd":
			if !slices.Equal(args, []string{"-T"}) {
				t.Fatal("unknown sshd", args)
			}
			return "port 2882\n", nil
		case "/usr/bin/ss":
			if !slices.Equal(args, []string{"-H", "-ltnp"}) {
				t.Fatal("unknown ss", args)
			}
			return "LISTEN 0 128 127.0.0.1:2882 0.0.0.0:* users:((\"sshd\",pid=99,fd=3))\n", nil
		case "/usr/bin/python3":
			if !slices.Equal(args, []string{"-I", "-B", "-c", intrusionConfigurationDumpScript}) {
				t.Fatal("unknown dump")
			}
			return string(st.Dump), nil
		case "/usr/bin/fail2ban-client":
			if len(args) != 3 || args[0] != "get" || args[1] != "sshd" {
				t.Fatal("mutator or unknown CLI", args)
			}
			switch args[2] {
			case "process-start":
				return p.Observation.Legacy.ProcessStart + "\n", nil
			case "maxretry", "maxmatches":
				return "5\n", nil
			case "bantime", "findtime":
				return "600\n", nil
			case "journalmatch":
				return "Current match filter:\n" + p.Observation.JournalMatch + "\n", nil
			case "filter-metadata":
				return string(meta), nil
			}
		}
		t.Fatal("unknown actual read", name, args)
		return "", nil
	}
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		st.Calls++
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > 8*time.Second {
			t.Fatal("unbounded inspector")
		}
		if st.ReadFailure {
			return "", errors.New("private read failure")
		}
		if name == "/usr/bin/python3" {
			if len(args) != 6 || args[3] != intrusionReadOnlyBatchScript || args[4] != p.Observation.Legacy.PID {
				t.Fatal("unknown peer read")
			}
			var v any
			switch args[5] {
			case "backend-actions":
				st.Snapshots++
				if st.BeforeActions != nil {
					st.BeforeActions(st.Snapshots)
				}
				v = st.Actions
			case "ban-timing":
				v = st.Timing
			default:
				t.Fatal("unknown mode", args[5])
			}
			b, _ := json.Marshal(v)
			return string(b), nil
		}
		if name == "/usr/sbin/iptables-save" || name == "/usr/sbin/ip6tables-save" {
			if slices.Equal(args, []string{"-V"}) {
				if strings.Contains(name, "ip6") {
					return "ip6tables-save v1.8.9 (nf_tables)\n", nil
				}
				return "iptables-save v1.8.9 (nf_tables)\n", nil
			}
			if len(args) != 0 {
				t.Fatal("unknown SAVE", args)
			}
			if strings.Contains(name, "ip6") {
				return string(st.Save6), nil
			}
			return string(st.Save4), nil
		}
		if name == "/usr/sbin/nft" {
			if slices.Equal(args, []string{"-j", "list", "ruleset"}) {
				st.Kernels++
				if st.BeforeKernel != nil {
					st.BeforeKernel(st.Kernels)
				}
				return string(st.Ruleset), nil
			}
			if slices.Equal(args, []string{"-j", "list", "tables"}) {
				return string(st.Directory), nil
			}
		}
		t.Fatal("unknown inspector", name, args)
		return "", nil
	}
	return s, lock, g, raw, st
}

func TestIntrusionBackendPhaseLiveReadsCompleteOriginalFourStages(t *testing.T) {
	for _, phase := range []string{"staged", "covered", "retired", "persisted"} {
		t.Run(phase, func(t *testing.T) {
			s, lock, g, raw, st := intrusionPhaseLiveFixture(t, phase)
			got, err := s.readIntrusionBackendPhase(context.Background(), lock, g, raw, phase)
			if err != nil || got.Phase != phase || len(got.Live.Timing.Bans) != 2 || st.Snapshots != 2 || st.Kernels != 2 {
				t.Fatal("paired full phase", phase, err)
			}
			pending, again, e := s.intrusionBackendGuardPending()
			if e != nil || !bytes.Equal(again, raw) || pending.Attempt != g.Attempt {
				t.Fatal("read changed pending", e)
			}
			if _, e = os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionBackendRecoveryDirectory)); !os.IsNotExist(e) {
				t.Fatal("read armed mutation")
			}
			intents, e := s.intrusionBackendIntentsRead(lock, g, raw)
			if e != nil || len(intents) != 0 {
				t.Fatal("read wrote intent", e)
			}
		})
	}
}

func TestIntrusionBackendPhaseLiveRejectsRuntimeDiskOrKernelDrift(t *testing.T) {
	for _, kind := range []string{"new-ban", "expiry", "same-address-new-time", "replacement-process", "target-recipe", "target-epoch", "old-recipe", "extra-action", "factory", "foreign-file", "foreign-tree-identity", "kernel-target-handle", "kernel-old-handle", "kernel-directory", "missing-coverage", "foreign-save", "failed-read", "changed-guard"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionPhaseLiveFixture(t, "covered")
			st.BeforeActions = func(n int) {
				if n != 2 {
					return
				}
				switch kind {
				case "new-ban":
					st.Timing.Bans = append(st.Timing.Bans, "127.0.0.4 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00")
				case "expiry":
					st.Timing.Bans = st.Timing.Bans[:1]
				case "same-address-new-time":
					st.Timing.Bans[0] = strings.ReplaceAll(st.Timing.Bans[0], "06:00:00", "06:00:01")
				case "replacement-process":
					st.Actions.ProcessStart += "1"
				case "target-recipe":
					st.Actions.Recipes[1].Values["actionban"] = "private-unknown-command"
				case "target-epoch":
					st.Actions.Recipes[1].Values["banEpoch"] = "1"
				case "old-recipe":
					st.Actions.Recipes[0].Values["banEpoch"] = "1"
				case "extra-action":
					st.Actions.Actions = append(st.Actions.Actions, "mail")
				case "factory":
					if e := os.WriteFile(s.systemPath("/etc/fail2ban/jail.d/"+intrusionFactoryBaseName), []byte("[sshd]\nport=22\n"), 0644); e != nil {
						t.Fatal(e)
					}
				case "foreign-file":
					if e := os.WriteFile(s.systemPath("/etc/fail2ban/jail.d/foreign.local"), []byte("# later admin\n"), 0644); e != nil {
						t.Fatal(e)
					}
				case "foreign-tree-identity":
					p := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
					b, e := os.ReadFile(p)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.Remove(p); e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(p, b, 0644); e != nil {
						t.Fatal(e)
					}
				}
			}
			st.BeforeKernel = func(n int) {
				if kind == "foreign-save" && n == 1 {
					// SAVE has already been read for round one. The following
					// round must observe this later policy instead of old bytes.
					st.Save4 = bytes.Replace(st.Save4, []byte(":INPUT ACCEPT"), []byte(":INPUT DROP"), 1)
				}
				if n != 2 {
					return
				}
				switch kind {
				case "kernel-target-handle":
					st.Ruleset = bytes.Replace(st.Ruleset, []byte(`"handle":2,"hook":"input"`), []byte(`"handle":200,"hook":"input"`), 1)
				case "kernel-old-handle":
					st.Ruleset = bytes.Replace(st.Ruleset, []byte(`"handle":1,"name":"filter"`), []byte(`"handle":101,"name":"filter"`), 1)
				case "kernel-directory":
					st.Directory = bytes.Replace(st.Directory, []byte(`"handle":1,"name":"f2b-table"`), []byte(`"handle":101,"name":"f2b-table"`), 1)
				case "missing-coverage":
					st.Ruleset = bytes.Replace(st.Ruleset, []byte(`"elem":["127.0.0.3"]`), []byte(`"elem":[]`), 1)
				case "foreign-save":
					st.Save4 = bytes.Replace(st.Save4, []byte(":INPUT ACCEPT"), []byte(":INPUT DROP"), 1)
				}
			}
			if kind == "failed-read" {
				st.ReadFailure = true
			}
			if kind == "changed-guard" {
				raw = append(raw, ' ')
			}
			if _, err := s.readIntrusionBackendPhase(context.Background(), lock, g, raw, "covered"); err == nil {
				t.Fatal("torn or foreign state accepted", kind)
			}
			if st.Snapshots > 2 || st.Kernels > 2 {
				t.Fatal("read retried")
			}
		})
	}
}

func TestIntrusionBackendPhaseLiveRejectsUnknownOrCanceledBeforeCommands(t *testing.T) {
	for _, kind := range []string{"phase", "canceled", "lock"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, st := intrusionPhaseLiveFixture(t, "covered")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			phase := "covered"
			if kind == "phase" {
				phase = "committed"
			}
			if kind == "canceled" {
				cancel()
			}
			if kind == "lock" {
				lock.Close()
			}
			if _, err := s.readIntrusionBackendPhase(ctx, lock, g, raw, phase); err == nil || st.Calls != 0 {
				t.Fatal("invalid observation reached command", kind, err, st.Calls)
			}
		})
	}
}

func TestIntrusionBackendPhaseLiveRejectsOrphanTargetWithoutRuntimeAction(t *testing.T) {
	s, lock, g, raw, st := intrusionPhaseLiveFixture(t, "covered")
	st.Actions.Actions = st.Actions.Actions[:1]
	st.Actions.Recipes = st.Actions.Recipes[:1]
	if _, err := s.readIntrusionBackendPhase(context.Background(), lock, g, raw, "staged"); err == nil {
		t.Fatal("valid-looking target table was adopted without its runtime action")
	}
	if st.Kernels != 1 || st.Snapshots != 1 {
		t.Fatal("orphan refusal retried or continued observation")
	}
}

func TestIntrusionBackendPhaseLiveTargetDiskOrderPreservesOriginalEvidence(t *testing.T) {
	s, _, g, _, st := intrusionPhaseLiveFixture(t, "persisted")
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	live := intrusionRuntimeState{Policy: p.TargetPolicy, Recipe: st.Actions.Recipes[0], FilterMetadata: p.Observation.FilterMetadata, JournalMatch: p.Observation.JournalMatch}
	before := bytes.Clone(st.Dump)
	old, err := intrusionEffectiveConfigurationDecode(st.Dump, live, p.Observation.Settings)
	if err != nil || old.Identity == p.DiskProjectionSHA256 {
		t.Fatal("fixture must expose real declaration-vs-plan ordering", err)
	}
	got, err := intrusionBackendTargetDiskIdentity(st.Dump, live, p.Observation.Settings)
	if err != nil || got != p.DiskProjectionSHA256 || !bytes.Equal(before, st.Dump) {
		t.Fatal("order-only comparison changed original or failed", err)
	}
	for _, kind := range []string{"duplicate", "missing", "unknown-command", "different-global"} {
		t.Run(kind, func(t *testing.T) {
			var dump intrusionEffectiveDump
			json.Unmarshal(before, &dump)
			for _, cmd := range dump.Commands {
				if len(cmd) == 5 && cmd[0] == "multi-set" && cmd[1] == "sshd" && cmd[2] == "action" {
					pairs := cmd[4].([]any)
					switch kind {
					case "duplicate":
						pairs[1] = pairs[0]
					case "missing":
						cmd[4] = pairs[:len(pairs)-1]
					case "unknown-command":
						pairs[0].([]any)[1] = "private-unknown-script"
					}
				}
			}
			if kind == "different-global" {
				dump.Commands[0][2] = "later-admin-global"
			}
			raw, _ := json.Marshal(dump)
			identity, e := intrusionBackendTargetDiskIdentity(raw, live, p.Observation.Settings)
			if e == nil && identity == p.DiskProjectionSHA256 {
				t.Fatal("ordering projection hid policy change", kind)
			}
		})
	}
	// No preparation, disk file or generic historical projection was rewritten.
	_, saved, e := s.intrusionBackendPlanRead(p.ID)
	if e != nil || !bytes.Equal(saved, g.Preparation) {
		t.Fatal("comparison rewrote original plan", e)
	}
}
