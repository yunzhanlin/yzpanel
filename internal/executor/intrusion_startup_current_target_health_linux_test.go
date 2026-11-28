//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"strconv"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Complete private archive and runtime/native samples remain constructed.
// This does not start/replace a service or claim actual SSH protection.
func intrusionCurrentTargetFixture(t *testing.T, original bool) (*intrusionStartupFileControl, intrusionStartupProtocolTargetArchive, intrusionStartupLaterTargetSample, [2]intrusionCurrentTicketObservation, uint32) {
	t.Helper()
	c, archive, s, generation, _ := intrusionLaterTargetFixture(t, 1)
	if original {
		claim := archive.image.Ledger.Claim
		s.Manager = intrusionRejoinManagerIdentity{"fail2ban.service", strconv.FormatUint(uint64(claim.PID), 10), strconv.FormatUint(claim.Start, 10), claim.InvocationID, archive.image.Ledger.Scope.Cgroup}
		s.Live.Actions.PID, s.Live.Actions.ProcessStart = s.Manager.PID, s.Manager.Start
		s.Live.Timing.PID, s.Live.Timing.ProcessStart = s.Manager.PID, s.Manager.Start
		props := maps.Clone(c.g.Startup.Properties)
		props["MainPID"], props["InvocationID"] = s.Manager.PID, s.Manager.InvocationID
		props["DropInPaths"] = "/" + intrusionStartupDropIn
		props["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
		props["Restart"], props["NeedDaemonReload"] = "on-failure", "no"
		s.Definition = intrusionStartupPropertiesRaw(props)
	}
	wire, _ := json.Marshal(s.Live.Timing)
	live, err := intrusionLiveBansDecode(wire, s.Manager.PID, s.Manager.Start)
	if err != nil {
		t.Fatal(err)
	}
	now := float64(time.Now().UnixNano()) / 1e9
	rows := make([]intrusionCurrentTicketRow, 0, len(live))
	for i, row := range live {
		rows = append(rows, intrusionCurrentTicketRow{intrusionStartupHandoffRow{row.Address.String(), now - 1.125, now + 598.875, 600, 3}, uint64(100 + i), true, true})
	}
	pid, _ := strconv.ParseUint(s.Manager.PID, 10, 32)
	start, _ := strconv.ParseUint(s.Manager.Start, 10, 64)
	var tickets [2]intrusionCurrentTicketObservation
	for i := range tickets {
		tickets[i] = intrusionCurrentTicketObservation{intrusionCurrentTicketMetadata{1, "current-ticket-metadata-v1", core.ID(), uint32(pid), start, c.g.Startup.BootID, c.g.Protection.NetNS, time.Now().UnixNano() + int64(i), int64(30*time.Second) + int64(i), rows}}
	}
	return c, archive, s, tickets, generation
}

func TestIntrusionCurrentTargetOriginalAndSuccessor(t *testing.T) {
	for _, original := range []bool{true, false} {
		t.Run(strconv.FormatBool(original), func(t *testing.T) {
			c, archive, s, tickets, generation := intrusionCurrentTargetFixture(t, original)
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			h, err := qualifyIntrusionStartupCurrentTargetPair(c.g, c.guard, archive, s, s, tickets, generation)
			if err != nil || h.OriginalRecipient != original || h.Runtime.Manager != s.Manager || len(h.Runtime.ActiveAddresses) != 2 || h.OriginalMatched != 0 || h.OriginalExpired != 0 || h.TicketSHA256[0] == h.TicketSHA256[1] {
				t.Fatal(h, err)
			}
			if _, err = qualifyIntrusionStartupLaterTargetPair(c.g, c.guard, archive, s, s, generation); (err != nil) == !original {
				t.Fatal("old successor-only contract changed", original, err)
			}
			// Even the new proof does not relax the old retirement contract.
			if original && qualifyIntrusionStartupTargetRetirementHealth(c.g, c.guard, archive, h.Runtime) == nil {
				t.Fatal("current proof silently authorized old retirement")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("read-only qualification changed files")
			}
		})
	}
}

func TestIntrusionCurrentTargetRejectsMixedMetadata(t *testing.T) {
	c, archive, s, tickets, generation := intrusionCurrentTargetFixture(t, true)
	for _, kind := range []string{"missing", "same-challenge", "pid", "start", "boot", "netns", "backwards-wall", "backwards-boot", "over-budget", "object-change", "renewed-end", "count-change", "missing-v6", "unbanned", "not-restored-extra", "zero-object", "unknown-profile", "old-profile", "factory", "kernel-v6", "native-present", "archive-capsule", "manager-conflict"} {
		t.Run(kind, func(t *testing.T) {
			pair := tickets
			for i := range pair {
				b, _ := json.Marshal(tickets[i].metadata)
				json.Unmarshal(b, &pair[i].metadata)
			}
			a, b := s, s
			saved := archive
			g := c.g
			switch kind {
			case "missing":
				pair[1] = intrusionCurrentTicketObservation{}
			case "same-challenge":
				pair[1].metadata.Nonce = pair[0].metadata.Nonce
			case "pid":
				pair[1].metadata.PID++
			case "start":
				pair[1].metadata.Start++
			case "boot":
				pair[1].metadata.Boot = core.ID()
			case "netns":
				pair[1].metadata.NetNS++
			case "backwards-wall":
				pair[1].metadata.WallNS = pair[0].metadata.WallNS - 1
			case "backwards-boot":
				pair[1].metadata.Boottime = pair[0].metadata.Boottime - 1
			case "over-budget":
				pair[1].metadata.Boottime += int64(31 * time.Second)
			case "object-change":
				pair[1].metadata.Rows[0].ObjectID++
			case "renewed-end":
				pair[1].metadata.Rows[0].Start++
				pair[1].metadata.Rows[0].End++
			case "count-change":
				pair[1].metadata.Rows[0].Count++
			case "missing-v6":
				pair[1].metadata.Rows = pair[1].metadata.Rows[:1]
			case "unbanned":
				pair[0].metadata.Rows[0].Banned = false
				pair[1].metadata.Rows[0].Banned = false
			case "not-restored-extra":
				// A new, non-original ticket may be naturally created (Restored=false),
				// but a mid-observation flag change is never silently accepted.
				pair[1].metadata.Rows[0].Restored = false
			case "zero-object":
				pair[0].metadata.Rows[0].ObjectID = 0
			case "unknown-profile":
				p := *g.Startup
				p.TicketMetadata = 2
				g.Startup = &p
			case "old-profile":
				p := *g.Startup
				p.TicketMetadata = 0
				g.Startup = &p
			case "factory":
				b.Factory.File.Inode++
			case "kernel-v6":
				b.Kernel.NftTables = []byte(`{"nftables":[]}`)
			case "native-present":
				b.Absent.Table.Present = true
			case "archive-capsule":
				saved.image.Ledger.Capsule.CapturedAt++
			case "manager-conflict":
				b.Manager.Start = "1"
			}
			if _, err := qualifyIntrusionStartupCurrentTargetPair(g, c.guard, saved, a, b, pair, generation); err == nil {
				t.Fatal("mixed or incomplete proof accepted", kind)
			}
		})
	}
}

func TestIntrusionCurrentTargetFixedReaderRefusesFixtureHost(t *testing.T) {
	c, archive, _, _, _ := intrusionCurrentTargetFixture(t, true)
	calls := 0
	c.s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		calls++
		t.Fatal("private constructed scope reached a live query")
		return "", nil
	}
	native, err := c.s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer native.Close()
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	if _, err = c.s.observeIntrusionStartupCurrentTargetHealth(context.Background(), c.lock, c.g, c.guard, archive, native); err == nil {
		t.Fatal("constructed native folder/scope accepted")
	}
	if calls != 0 || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("refusal mutated or queried host")
	}
}
