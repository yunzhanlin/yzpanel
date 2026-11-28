//go:build linux

package executor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Original bytes produced by the pre-change, separately compiled QA program.
// The contained process/packet values are fixtures, not actual service proof.
//
//go:embed testdata/intrusion-startup-legacy-m665.json
var intrusionTicketStartupLegacyGolden []byte

func TestIntrusionTicketStartupLegacyOriginalBytes(t *testing.T) {
	var rows []struct {
		Format int    `json:"format"`
		Guard  []byte `json:"guard"`
	}
	if err := json.Unmarshal(intrusionTicketStartupLegacyGolden, &rows); err != nil || len(rows) != 4 {
		t.Fatal("original baseline", err)
	}
	for _, row := range rows {
		t.Run(strconv.Itoa(row.Format), func(t *testing.T) {
			g, err := intrusionBackendGuardDecode(row.Guard)
			if err != nil || g.Startup.Format != row.Format || g.Startup.TicketMetadata != 0 {
				t.Fatal("old original guard no longer readable", err)
			}
			raw, err := intrusionBackendGuardEncode(g)
			if err != nil || !bytes.Equal(raw, row.Guard) || bytes.Contains(raw, []byte(`"ticket_metadata"`)) {
				t.Fatal("old wire or derived launcher changed", err)
			}
			images, err := intrusionStartupSteadyImagesForPlan(g.Startup)
			legacy := intrusionStartupSteadyImages()
			if err != nil || !bytes.Equal(images[0].Data, legacy[0].Data) || !bytes.Equal(images[1].Data, legacy[1].Data) ||
				hardeningJournalDigest(images[0].Data) != "98cb6fcb01ca35f69acc2bf2327bd0b6a46819ff0c6caa46aff283f402ead8dc" {
				t.Fatal("legacy permanent image changed", err)
			}
		})
	}
}

func TestIntrusionTicketStartupExplicitProfile(t *testing.T) {
	_, _, g, guard := intrusionStartupFilesFixtureWithFormat(t, true, 4, 1)
	decoded, err := intrusionBackendGuardDecode(guard)
	if err != nil || decoded.Startup.TicketMetadata != 1 {
		t.Fatal("new profile not sealed by the original guard", err)
	}
	launcher := string(g.Startup.Files[0].After.Data)
	main := launcher[strings.LastIndex(launcher, "\n\nif __name__ == \"__main__\":"):]
	if !strings.HasPrefix(main, "\n\nif __name__ == \"__main__\":\n    install_current_ticket_metadata_query()\n    rows, captured_at = claim_startup_ticket_handoff(") ||
		strings.Count(launcher, "def install_current_ticket_metadata_query():") != 1 {
		t.Fatal("temporary target query was not installed before command wrappers")
	}
	images, err := intrusionStartupSteadyImagesForPlan(g.Startup)
	if err != nil || !bytes.HasSuffix(images[0].Data, []byte("\n\nif __name__ == \"__main__\":\n    install_current_ticket_metadata_query()\n    start_managed_server()\n")) ||
		!bytes.Equal(images[1].Data, intrusionStartupSteadyImages()[1].Data) {
		t.Fatal("fixed permanent query or unchanged unit target", err)
	}
	for _, bad := range []intrusionStartupPlan{{Format: 1, TicketMetadata: 1}, {Format: 2, TicketMetadata: 1}, {Format: 3, TicketMetadata: 1}, {Format: 4, TicketMetadata: 2}, {Format: 4, TicketMetadata: -1}} {
		if _, err = intrusionStartupSteadyImagesForPlan(&bad); err == nil {
			t.Fatal("unknown profile accepted", bad.Format, bad.TicketMetadata)
		}
	}
	// An old sealed plan cannot gain the capability by inserting one key.
	var rows []struct {
		Format int    `json:"format"`
		Guard  []byte `json:"guard"`
	}
	json.Unmarshal(intrusionTicketStartupLegacyGolden, &rows)
	var old map[string]any
	json.Unmarshal(rows[3].Guard, &old)
	old["startup"].(map[string]any)["ticket_metadata"] = 1
	injected, _ := json.Marshal(old)
	if _, err = intrusionBackendGuardDecode(injected); err == nil {
		t.Fatal("new query retroactively attached to old original images")
	}
}

func TestIntrusionTicketStartupPermanentArchiveVersions(t *testing.T) {
	for _, version := range []int{0, 1} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			var c *intrusionStartupFileControl
			var capture func(context.Context) ([]byte, error)
			if version == 0 {
				c, _, capture = intrusionTargetArchiveProtocolFixture(t)
			} else {
				c, _, capture = intrusionTargetArchiveProtocolFixture(t, 1)
			}
			raw, err := capture(context.Background())
			if err != nil {
				t.Fatal("private original graph", err)
			}
			image, err := decodeIntrusionStartupTargetArchiveProtocol(raw)
			if err != nil {
				t.Fatal("complete protocol", err)
			}
			base := intrusionStartupFileDirectory + "/" + intrusionBackendOperationName(c.g) + "/" + intrusionStartupDefinitionDirectory + "/"
			var intent intrusionStartupSteadyIntent
			if err = json.Unmarshal(image.Startup.Files[base+intrusionStartupSteadyLeaf], &intent); err != nil || intent.Format != 2+version {
				t.Fatal("wrong permanent evidence version", err)
			}
			definition, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, false)
			if err != nil {
				t.Fatal(err)
			}
			defer definition.Close()
			original := intent
			for i := range intent.Files {
				intent.Files[i].Staged = intrusionRejoinPin{}
			}
			out, pin, err := readIntrusionStartupSteadyIntent(definition, intent)
			if err != nil || !pin.Exists || out != original {
				t.Fatal("same original intent unreadable", err)
			}
			wrong := intent
			wrong.Format = 3 - version
			if _, _, err = readIntrusionStartupSteadyIntent(definition, wrong); err == nil {
				t.Fatal("cross-version permanent image adopted")
			}
		})
	}
}

func TestIntrusionTicketStartupFixedFreshReader(t *testing.T) {
	_, s, g, _ := intrusionStartupFilesFixtureWithFormat(t, true, 4, 1)
	manager := g.Startup.Manager
	pid, _ := strconv.ParseUint(manager.PID, 10, 32)
	start, _ := strconv.ParseUint(manager.Start, 10, 64)
	calls := 0
	bad := false
	nonces := []string{}
	interrupted := errors.New("private lost query response")
	fail := false
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("read-only query used mutation runner")
		return "", nil
	}
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		if name != "/usr/bin/fail2ban-client" || len(args) != 4 || args[0] != "get" || args[1] != "sshd" || args[2] != "panel-current-tickets" || !core.ValidID(args[3]) {
			t.Fatal("variable query or path", name, args)
		}
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 4*time.Second {
			t.Fatal("query budget widened")
		}
		nonces = append(nonces, args[3])
		if fail {
			return "", interrupted
		}
		boot, err := intrusionCurrentClock()
		if err != nil {
			return "", err
		}
		v := intrusionCurrentTicketMetadata{1, "current-ticket-metadata-v1", args[3], uint32(pid), start, g.Startup.BootID, g.Protection.NetNS, time.Now().UnixNano(), boot, []intrusionCurrentTicketRow{}}
		if bad {
			v.Nonce = core.ID()
		}
		raw, err := json.Marshal(v)
		return string(raw), err
	}
	for i := 0; i < 2; i++ {
		if _, err := s.readIntrusionCurrentTickets(context.Background(), g, manager); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || nonces[0] == nonces[1] {
		t.Fatal("cached query/challenge reused")
	}
	bad = true
	if _, err := s.readIntrusionCurrentTickets(context.Background(), g, manager); err == nil || calls != 3 {
		t.Fatal("unknown reply retried/adopted", calls, err)
	}
	fail = true
	if _, err := s.readIntrusionCurrentTickets(context.Background(), g, manager); !errors.Is(err, interrupted) || calls != 4 {
		t.Fatal("lost response repeated", calls, err)
	}
	old := g
	plan := *g.Startup
	plan.TicketMetadata = 0
	old.Startup = &plan
	if _, err := s.readIntrusionCurrentTickets(context.Background(), old, manager); err == nil || calls != 4 {
		t.Fatal("old plan gained query by fallback", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.readIntrusionCurrentTickets(ctx, g, manager); !errors.Is(err, context.Canceled) || calls != 4 {
		t.Fatal("cancelled query dispatched", calls, err)
	}
}

func TestIntrusionTicketStartupRenderedStockModule(t *testing.T) {
	_, _, g, _ := intrusionStartupFilesFixtureWithFormat(t, true, 4, 1)
	images, err := intrusionStartupSteadyImagesForPlan(g.Startup)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"temporary", "permanent"} {
		t.Run(mode, func(t *testing.T) {
			launcher := g.Startup.Files[0].After.Data
			if mode == "permanent" {
				launcher = images[0].Data
			}
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			code := "__name__='panel_rendered_ticket_module'\n" + string(launcher) + "\n" + intrusionCurrentTicketProbeNativeTest
			cmd := exec.CommandContext(ctx, "/usr/bin/python3.11", "-I", "-B", "-c", code, t.TempDir())
			raw, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("rendered %s stock component: %v\n%s", mode, err, raw)
			}
			var proof struct {
				Passed bool              `json:"passed"`
				Frames []json.RawMessage `json:"frames"`
			}
			if err = json.Unmarshal(raw, &proof); err != nil || !proof.Passed || len(proof.Frames) != 2 {
				t.Fatalf("rendered private receipt %v\n%s", err, raw)
			}
			t.Logf("rendered-%s-SHA256=%s private-stock-receipt=%s", mode, hardeningJournalDigest(launcher), raw)
		})
	}
}
