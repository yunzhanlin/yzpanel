//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"local/panel/internal/core"
)

// Real private archived files; later PID/native snapshots are constructed.
func intrusionLaterTargetFixture(t *testing.T, metadata ...int) (*intrusionStartupFileControl, intrusionStartupProtocolTargetArchive, intrusionStartupLaterTargetSample, uint32, *os.Root) {
	t.Helper()
	c, root, capture := intrusionFixedArchiveFixture(t, metadata...)
	raw, err := capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	image, err := decodeIntrusionStartupTargetArchiveProtocol(raw)
	if err != nil {
		t.Fatal(err)
	}
	folder, _, err := intrusionBackendOpenPrivate(root, intrusionStartupArchiveDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	name := intrusionBackendOperationName(c.g) + ".json"
	if err = folder.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	_, pin, err := intrusionRejoinRead(folder, name, name, intrusionStartupArchiveBytes)
	if err != nil {
		t.Fatal(err)
	}
	archive := intrusionStartupProtocolTargetArchive{image, pin}
	p, err := intrusionBackendPlanDecode(c.g.Preparation, c.g.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The helper supplies only the fixed target packet shape and live labels.
	// It does not supply an identity/claim for this archive or execute a daemon.
	_, _, _, _, _, _, _, live, kernel := intrusionStartupTargetControlFixture(t, 4)
	var model intrusionStartupProtectionModel
	prefix := intrusionStartupProtectionDirectory + "/" + intrusionBackendOperationName(c.g) + "/" + c.g.Protection.Control + "/"
	if err = json.Unmarshal(image.Startup.Files[prefix+"model.json"], &model); err != nil {
		t.Fatal(err)
	}
	live.Configuration, live.Factory, live.Dump = model.Current.Configuration, p.TargetFactoryFile, model.Current.EffectiveDump
	manager := intrusionRejoinManagerIdentity{"fail2ban.service", strconv.FormatUint(uint64(image.Ledger.Claim.PID)+100, 10), strconv.FormatUint(image.Ledger.Claim.Start+100, 10), core.ID(), image.Ledger.Scope.Cgroup}
	live.Actions.PID, live.Actions.ProcessStart = manager.PID, manager.Start
	live.Timing.PID, live.Timing.ProcessStart = manager.PID, manager.Start
	props := maps.Clone(c.g.Startup.Properties)
	props["MainPID"], props["InvocationID"] = manager.PID, manager.InvocationID
	props["DropInPaths"] = "/" + intrusionStartupDropIn
	props["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
	props["Restart"], props["NeedDaemonReload"] = "on-failure", "no"
	generation := c.g.Protection.BeforeGeneration + 10
	packet := []byte("constructed native ENOENT response, never submitted")
	absent := intrusionStartupProtectionOriginSnapshot{Table: intrusionStartupProtectionTableProof{Format: 1, IntentSHA256: image.Custody.Native[0].SHA256, Table: c.g.Protection.Table, NetNS: c.g.Protection.NetNS, Generation: generation, RawSHA256: hardeningJournalDigest(packet), AbsenceConfirmed: true}, NativeTable: packet}
	sample := intrusionStartupLaterTargetSample{manager, image.Ledger.Restart.ManagerOwner, intrusionStartupPropertiesRaw(props), live, kernel, absent, image.Factory}
	nativePath := filepath.Join(c.s.Config.SecurityDir, filepath.FromSlash(prefix), "native")
	native, err := os.OpenRoot(nativePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { native.Close() })
	return c, archive, sample, generation, native
}

func TestIntrusionLaterTargetPairHasIndependentCurrentLifetime(t *testing.T) {
	c, archive, original, generation, _ := intrusionLaterTargetFixture(t)
	for _, mode := range []string{"nonempty", "empty-table", "empty-no-table"} {
		t.Run(mode, func(t *testing.T) {
			raw, _ := json.Marshal(original)
			var s intrusionStartupLaterTargetSample
			json.Unmarshal(raw, &s)
			if mode != "nonempty" {
				s.Live.Timing.Bans = []string{}
				p, _ := intrusionBackendPlanDecode(c.g.Preparation, c.g.ID)
				if mode == "empty-no-table" {
					s.Kernel.NftRuleset, _, _, _ = intrusionBackendSplitNft(s.Kernel.NftRuleset, p.TargetPolicy.Table, false)
					s.Kernel.NftTables, _, _, _ = intrusionBackendSplitNft(s.Kernel.NftTables, p.TargetPolicy.Table, true)
				} else {
					var d map[string][]map[string]any
					json.Unmarshal(s.Kernel.NftRuleset, &d)
					for _, v := range d["nftables"] {
						if set, ok := v["set"].(map[string]any); ok {
							set["elem"] = []any{}
						}
					}
					s.Kernel.NftRuleset, _ = json.Marshal(d)
				}
			}
			out, err := qualifyIntrusionStartupLaterTargetPair(c.g, c.guard, archive, s, s, generation)
			n := 2
			if mode != "nonempty" {
				n = 0
			}
			if err != nil || out.Manager == c.g.Startup.Manager || out.Manager.InvocationID == archive.image.Ledger.Claim.InvocationID || len(out.ActiveAddresses) != n || out.TargetPresent != (mode != "empty-no-table") || out.Archive != archive.pin {
				t.Fatal(mode, out, err)
			}
		})
	}
}

func TestIntrusionLaterTargetPairRejectsBorrowedOrMixedEvidence(t *testing.T) {
	c, archive, original, generation, _ := intrusionLaterTargetFixture(t)
	raw, _ := json.Marshal(original)
	for _, kind := range []string{"original-recipient", "mixed-manager", "owner", "unloaded", "unowned-definition", "factory", "original-wire", "missing-wire", "recipe", "legacy-action", "wrong-factory", "config", "dump", "old-generation", "native-present", "native-namespace", "native-generation", "native-intent", "native-raw", "native-shape", "missing-v6", "target-handle", "directory", "missing-archive", "guard"} {
		t.Run(kind, func(t *testing.T) {
			var a, b intrusionStartupLaterTargetSample
			json.Unmarshal(raw, &a)
			json.Unmarshal(raw, &b)
			saved := archive
			guard := c.guard
			gen := generation
			switch kind {
			case "original-recipient":
				m := archive.image.Ledger.Claim
				a.Manager.PID = strconv.FormatUint(uint64(m.PID), 10)
				a.Manager.Start = strconv.FormatUint(m.Start, 10)
				a.Manager.InvocationID = m.InvocationID
				b.Manager = a.Manager
			case "mixed-manager":
				b.Manager.InvocationID = core.ID()
			case "owner":
				b.Owner = ":1.999"
			case "unloaded":
				b.Definition += "NeedDaemonReload=yes\n"
			case "unowned-definition":
				a.Definition = "MainPID=" + a.Manager.PID + "\n"
				b.Definition = a.Definition
			case "factory":
				b.Factory.File.Inode++
			case "original-wire":
				a.Live.Timing.PID = c.g.Startup.Manager.PID
				b.Live.Timing = a.Live.Timing
			case "missing-wire":
				a.Live.Timing.Bans = []string{}
				b.Live.Timing = a.Live.Timing
			case "recipe":
				a.Live.Actions.Recipes[0].Values["banEpoch"] = "1"
				b.Live.Actions = a.Live.Actions
			case "legacy-action":
				a.Live.Actions.Actions = []string{intrusionLegacyAction}
				b.Live.Actions = a.Live.Actions
			case "wrong-factory":
				a.Live.Factory.Data = []byte("other")
				b.Live.Factory = a.Live.Factory
			case "config":
				a.Live.Configuration.Bytes++
				b.Live.Configuration = a.Live.Configuration
			case "dump":
				a.Live.Dump = []byte("{}\n")
				b.Live.Dump = a.Live.Dump
			case "old-generation":
				gen = c.g.Protection.BeforeGeneration
			case "native-present":
				a.Absent.Table.Present = true
			case "native-namespace":
				a.Absent.Table.NetNS++
			case "native-generation":
				a.Absent.Table.Generation++
			case "native-intent":
				a.Absent.Table.IntentSHA256 = core.Hash("other")
			case "native-raw":
				a.Absent.NativeTable = append(a.Absent.NativeTable, 'x')
			case "native-shape":
				a.Absent.Shape.NativeRules = []byte("not absent")
			case "missing-v6":
				a.Kernel.NftRuleset = bytes.ReplaceAll(a.Kernel.NftRuleset, []byte("2001:db8::3"), []byte("2001:db8::4"))
			case "target-handle":
				var d map[string][]map[string]map[string]any
				if err := json.Unmarshal(b.Kernel.NftRuleset, &d); err != nil {
					t.Fatal(err)
				}
				changed := false
				for _, o := range d["nftables"] {
					if table, ok := o["table"]; ok && table["family"] == "inet" {
						if h, ok := table["handle"].(float64); ok {
							table["handle"] = h + 1
							changed = true
							break
						}
					}
				}
				if !changed {
					t.Fatal("fixture has no target handle")
				}
				b.Kernel.NftRuleset, _ = json.Marshal(d)
			case "directory":
				b.Kernel.NftTables = []byte(`{"nftables":[]}`)
			case "missing-archive":
				saved.pin.Exists = false
			case "guard":
				guard = append(append([]byte(nil), guard...), '\n')
			}
			if _, err := qualifyIntrusionStartupLaterTargetPair(c.g, guard, saved, a, b, gen); err == nil {
				t.Fatal("borrowed or incomplete later health accepted", kind)
			}
		})
	}
}

func TestIntrusionLaterTargetFixedReaderChecksOriginalsBeforeNative(t *testing.T) {
	c, archive, _, _, native := intrusionLaterTargetFixture(t)
	if err := c.s.intrusionStartupTargetArchiveCurrent(c.g, c.guard, archive); err != nil {
		t.Fatal(err)
	}
	if err := intrusionStartupLaterTargetNativeCurrent(native, archive); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	denied := func(context.Context, string, ...string) (string, error) { calls++; return "", os.ErrPermission }
	c.s.Config.Run, c.s.Config.Inspect = denied, denied
	if _, err := c.s.observeIntrusionStartupLaterTargetHealth(context.Background(), c.lock, c.g, c.guard, archive, native); err == nil || calls != 0 {
		t.Fatal("constructed host identity reached native or live command", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("failed preflight changed original evidence")
	}
	if err := native.WriteFile("unknown.partial", []byte("unknown"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := intrusionStartupLaterTargetNativeCurrent(native, archive); err == nil {
		t.Fatal("unknown native evidence admitted")
	}
	if _, err := native.Stat("unknown.partial"); err != nil {
		t.Fatal("reader removed unknown evidence", err)
	}
	// Explicit cleanup of this test's newly-created sentinel, not product repair.
	if err := native.Remove("unknown.partial"); err != nil {
		t.Fatal(err)
	}
	if err := native.WriteFile(archive.image.Custody.Native[3].Label, []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := intrusionStartupLaterTargetNativeCurrent(native, archive); err == nil {
		t.Fatal("changed native original admitted")
	}
	path := filepath.Join(c.s.Config.SecurityDir, intrusionStartupArchiveDirectory, archive.pin.Label)
	if err := os.WriteFile(path, []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.s.intrusionStartupTargetArchiveCurrent(c.g, c.guard, archive); err == nil {
		t.Fatal("changed archive admitted")
	}
	if _, err := c.s.observeIntrusionStartupLaterTargetHealth(context.Background(), c.lock, c.g, c.guard, archive, native); err == nil || calls != 0 {
		t.Fatal("invalid originals reached live reader", calls, err)
	}
}

func TestIntrusionLaterTargetPermanentFilesRequireOriginalInodes(t *testing.T) {
	c, archive, _, _, _ := intrusionLaterTargetFixture(t)
	if err := c.s.intrusionStartupLaterTargetPermanentCurrent(c.g, archive); err != nil {
		t.Fatal(err)
	}
	relative, _, err := intrusionStartupFileTarget(c.g, "launcher")
	if err != nil {
		t.Fatal(err)
	}
	path := c.s.systemPath("/" + relative)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// A copy with exactly the same bytes/mode has a new inode and cannot adopt
	// the original publication. Only this private fixture is modified.
	copy := path + ".m661-private-copy"
	if err = os.WriteFile(copy, body, info.Mode()); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(copy, path); err != nil {
		t.Fatal(err)
	}
	if err = c.s.intrusionStartupLaterTargetPermanentCurrent(c.g, archive); err == nil {
		t.Fatal("same-content replacement adopted original permanent publication")
	}
}
