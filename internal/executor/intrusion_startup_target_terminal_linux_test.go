//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"strconv"
	"testing"

	"local/panel/internal/core"
)

type intrusionTargetTerminalFixtureState struct {
	c       *intrusionStartupFileControl
	retired intrusionStartupRetiredTargetArchive
	read    func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error)
	first   intrusionStartupTargetTerminalCandidate
	image   intrusionBackendHistoryImage
}

func intrusionTargetTerminalFixture(t *testing.T) intrusionTargetTerminalFixtureState {
	t.Helper()
	c, a, read := intrusionTargetRetirementFixture(t)
	retired, err := c.s.retireIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, a, read)
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), retired, read)
	if err != nil {
		t.Fatal(err)
	}
	image, err := c.s.intrusionBackendHistoryImageRead()
	if err != nil {
		t.Fatal(err)
	}
	return intrusionTargetTerminalFixtureState{c, retired, read, first, image}
}

func TestIntrusionTargetTerminalCandidateIsReadOnlyAndNotLegacyAuthority(t *testing.T) {
	f := intrusionTargetTerminalFixture(t)
	c := f.c
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	read := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupProtocolTargetArchive, n *os.Root) (intrusionStartupLaterTargetHealth, error) {
		calls++
		return f.read(ctx, l, g, b, a, n)
	}
	candidate, err := c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, read)
	if err != nil || calls != 1 || candidate.record.Format != 2 || len(candidate.record.ActiveAddresses) != 2 {
		t.Fatal("fixed candidate observation", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("preparation wrote terminal, intent, timestamp or guard")
	}
	decoded, g, err := decodeIntrusionStartupTargetTerminal(candidate.raw, c.g.ID)
	if err != nil || !reflect.DeepEqual(decoded, candidate.record) || !reflect.DeepEqual(g, c.g) {
		t.Fatal("candidate decoder", err)
	}
	if _, _, err = intrusionStartupTerminalDecode(candidate.raw, c.g.ID); err == nil {
		t.Fatal("old previous-backend terminal adopted target state")
	}
	if _, err = qualifyIntrusionStartupTargetTerminalHistory(f.image, candidate.raw, c.g.ID); err != nil {
		t.Fatal("complete original graph", err)
	}
	if _, _, err = decodeIntrusionStartupTargetTerminal(append(bytes.Clone(candidate.raw), '\n'), c.g.ID); err == nil {
		t.Fatal("noncanonical extra line admitted")
	}
	root, err := c.s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err = root.Lstat(intrusionStartupTerminals); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preparation created terminal directory", err)
	}
	guard, err := c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("candidate removed original guard", err)
	}
	// Explicit private fixture file, not publication by a product function.
	// Even a graph-valid future schema must not open today's normal gate.
	dir, _, err := intrusionBackendOpenPrivate(root, intrusionStartupTerminals, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = dir.WriteFile(c.g.ID+".json", candidate.raw, 0600); err != nil {
		t.Fatal(err)
	}
	image, err := c.s.intrusionBackendHistoryImageRead()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = qualifyIntrusionStartupTargetTerminalHistory(image, candidate.raw, c.g.ID); err != nil {
		t.Fatal("private stored graph", err)
	}
	if err = intrusionBackendHistoryValidate(image); err == nil {
		t.Fatal("future candidate implicitly opened ordinary closed-history admission")
	}
	if _, _, err = c.s.intrusionStartupTerminalRead(c.g.ID); err == nil {
		t.Fatal("old installed terminal reader adopted target schema")
	}
	guard, err = c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("private stored candidate removed guard", err)
	}
}

func TestIntrusionTargetTerminalRejectsResealedOrMixedHistory(t *testing.T) {
	f := intrusionTargetTerminalFixture(t)
	c := f.c
	for _, kind := range []string{"format", "state", "recovery-original", "recovery-attempt", "pending-inode", "pending-digest", "archive-inode", "intent-inode", "observer-inode", "observer-bytes", "retired-inode", "retired-body", "unknown-retired", "ghost-data", "ghost-terminal", "unknown-operation", "legacy-terminal", "old-manager", "recipient-manager", "generation", "generation-before-intent", "missing-target", "nil-addresses", "mapped-address", "duplicate-address", "unordered-address", "policy", "intent-manager", "intent-future", "resealed-archive"} {
		t.Run(kind, func(t *testing.T) {
			var record intrusionStartupTargetTerminal
			if err := json.Unmarshal(f.first.raw, &record); err != nil {
				t.Fatal(err)
			}
			v := intrusionBackendHistoryImage{maps.Clone(f.image.Pins), maps.Clone(f.image.Data)}
			op := intrusionBackendOperationName(c.g)
			retired := intrusionStartupRetiredDirectory + "/" + op + "/"
			intentName := retired + intrusionStartupRetirementIntentLeaf
			put := func(name string, raw []byte) {
				p := v.Pins[name]
				p.Size, p.SHA256 = int64(len(raw)), hardeningJournalDigest(raw)
				v.Pins[name], v.Data[name] = p, raw
			}
			var intent intrusionStartupTargetRetirementIntent
			json.Unmarshal(v.Data[intentName], &intent)
			switch kind {
			case "format":
				record.Format = 1
			case "state":
				record.State = intrusionStartupTerminalState
			case "recovery-original":
				record.RecoveryJobID = c.g.ID
			case "recovery-attempt":
				record.RecoveryJobID = c.g.Attempt
			case "pending-inode":
				record.Pending.Inode = 0
			case "pending-digest":
				record.Pending.SHA256 = core.Hash("different pending")
			case "archive-inode":
				record.Archive.Inode++
			case "intent-inode":
				p := v.Pins[intentName]
				p.Inode++
				v.Pins[intentName] = p
			case "observer-inode", "observer-bytes":
				name := intrusionStartupTerminalOriginalPaths(op)[3]
				p := v.Pins[name]
				if kind == "observer-inode" {
					p.Inode++
					v.Pins[name] = p
				} else {
					put(name, []byte("{}\n"))
					record.Original[3] = v.Pins[name]
				}
			case "retired-inode":
				record.Retired[0].Inode++
			case "retired-body":
				put(retired+intrusionStartupFileDirectory+"/"+op+"/spec.json", []byte("{}\n"))
			case "unknown-retired", "unknown-operation":
				name := retired + "unknown.json"
				if kind == "unknown-operation" {
					name = intrusionBackendOperations + "/" + op + "/unknown.json"
				}
				p := record.Original[0]
				p.Label = name
				v.Pins[name] = p
				put(name, []byte("{}\n"))
			case "ghost-data":
				v.Data[retired+"unindexed.json"] = []byte("{}\n")
			case "ghost-terminal":
				v.Data[intrusionStartupTerminals+"/"+c.g.ID+".json"] = []byte("{}\n")
			case "legacy-terminal":
				name := intrusionBackendTerminals + "/" + c.g.ID + ".json"
				p := record.Original[0]
				p.Label = name
				v.Pins[name] = p
			case "old-manager":
				record.Manager = c.g.Startup.Manager
			case "recipient-manager":
				claim := f.retired.archive.image.Ledger.Claim
				record.Manager.PID, record.Manager.Start = strconv.FormatUint(uint64(claim.PID), 10), strconv.FormatUint(claim.Start, 10)
				record.Manager.InvocationID = claim.InvocationID
			case "generation":
				record.Generation = c.g.Protection.BeforeGeneration
			case "generation-before-intent":
				intent.FirstGeneration = record.Generation + 1
				raw, _ := json.Marshal(intent)
				put(intentName, append(raw, '\n'))
				record.Intent = v.Pins[intentName]
				record.Intent.Label = intrusionStartupRetirementIntentLeaf
			case "missing-target":
				record.TargetPresent, record.TargetPolicySHA256 = false, ""
			case "nil-addresses":
				record.ActiveAddresses = nil
			case "mapped-address":
				record.ActiveAddresses = []string{"::ffff:127.0.0.1"}
			case "duplicate-address":
				record.ActiveAddresses = []string{"127.0.0.1", "127.0.0.1"}
			case "unordered-address":
				record.ActiveAddresses = []string{"::1", "127.0.0.1"}
			case "policy":
				record.TargetPolicySHA256 = "partial"
			case "intent-manager", "intent-future":
				if kind == "intent-manager" {
					intent.FirstManager = c.g.Startup.Manager
				} else {
					intent.At = "9999-01-01T00:00:00Z"
				}
				raw, _ := json.Marshal(intent)
				put(intentName, append(raw, '\n'))
				record.Intent = v.Pins[intentName]
				record.Intent.Label = intrusionStartupRetirementIntentLeaf
			case "resealed-archive":
				name := intrusionStartupArchiveDirectory + "/" + record.Archive.Label
				var archive intrusionStartupTargetArchive
				json.Unmarshal(v.Data[name], &archive)
				archive.Custody.Native[0].SHA256 = core.Hash("changed native source")
				raw, _ := json.Marshal(archive)
				put(name, append(raw, '\n'))
				record.Archive = v.Pins[name]
				record.Archive.Label = op + ".json"
				intent.Archive = record.Archive
				raw, _ = json.Marshal(intent)
				put(intentName, append(raw, '\n'))
				record.Intent = v.Pins[intentName]
				record.Intent.Label = intrusionStartupRetirementIntentLeaf
			}
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = qualifyIntrusionStartupTargetTerminalHistory(v, append(raw, '\n'), c.g.ID); err == nil {
				t.Fatal("mixed historical candidate admitted", kind)
			}
		})
	}
}

func TestIntrusionTargetTerminalUnknownOrStaleKeepsOriginalPending(t *testing.T) {
	f := intrusionTargetTerminalFixture(t)
	c := f.c
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	unknown := errors.New("private unknown later current health")
	deny := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupLaterTargetHealth, error) {
		calls++
		return intrusionStartupLaterTargetHealth{}, unknown
	}
	stale := f.retired
	stale.directories[0].Inode++
	if _, err := c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), stale, deny); err == nil || calls != 0 {
		t.Fatal("stale retirement reached current reader", calls, err)
	}
	if _, err := c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, c.g.ID, f.retired, deny); err == nil || calls != 0 {
		t.Fatal("ambiguous recovery reached reader", calls, err)
	}
	if _, err := c.s.prepareIntrusionStartupTargetTerminalWithHealth(context.Background(), c.lock, c.g, c.guard, core.ID(), f.retired, deny); !errors.Is(err, unknown) || calls != 1 {
		t.Fatal("unknown current health accepted", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("failed candidate preparation modified original evidence")
	}
}
