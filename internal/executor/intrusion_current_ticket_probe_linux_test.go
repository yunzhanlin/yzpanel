//go:build linux

package executor

import (
	"context"
	_ "embed"
	"encoding/json"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

//go:embed intrusion_current_ticket_probe_native_test.py
var intrusionCurrentTicketProbeNativeTest string

func TestIntrusionCurrentTicketMetadataStrictShapeAndOriginalScalars(t *testing.T) {
	const wall int64 = 1795200000000000000
	nonce := core.ID()
	manager := intrusionRejoinManagerIdentity{"fail2ban.service", "42", "100", core.ID(), "/system.slice/fail2ban.service"}
	w := intrusionCurrentTicketWindow{wall - 1000000, wall + 1000000, 1000000000, 1001000000}
	start := float64(wall/1000000000) - 2 + .6884
	rows := []intrusionCurrentTicketRow{
		{intrusionStartupHandoffRow{"127.0.0.82", start, start + 600, 600, 7}, 1234, true, true},
		{intrusionStartupHandoffRow{"2001:db8::82", start, 0x7fffffffffff, -1, 3}, 1235, true, true},
	}
	base := intrusionCurrentTicketMetadata{1, "current-ticket-metadata-v1", nonce, 42, 100, "fixed-test-boot", 123, wall, 1000500000, rows}
	encoded, _ := json.Marshal(base)
	original := intrusionStartupHandoffCapsule{Format: 1, CapturedAt: float64(wall/1000000000) - 1, Rows: []intrusionStartupBoundHandoffRow{}}
	for _, row := range rows {
		original.Rows = append(original.Rows, intrusionStartupBoundHandoffRow{row.intrusionStartupHandoffRow, core.Hash("private original")})
	}
	decode := func(raw []byte) (intrusionCurrentTicketObservation, error) {
		return decodeIntrusionCurrentTicketMetadata(raw, nonce, manager, base.Boot, base.NetNS, w)
	}
	observed, err := decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if n, expired, err := compareIntrusionCurrentOriginalTickets(observed, original); err != nil || n != 2 || expired != 0 {
		t.Fatal(n, expired, err)
	}
	for _, kind := range []string{"nonce", "pid", "start", "boot", "netns", "clock", "policy", "null-rows", "future-start", "duplicate-object", "duplicate-address", "mapped-address", "missing-flag", "null-flag", "unknown-field", "duplicate-field"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionCurrentTicketMetadata
			json.Unmarshal(encoded, &v)
			switch kind {
			case "nonce":
				v.Nonce = core.ID()
			case "pid":
				v.PID++
			case "start":
				v.Start++
			case "boot":
				v.Boot = "another"
			case "netns":
				v.NetNS++
			case "clock":
				v.WallNS = w.WallBefore - 1
			case "policy":
				v.Policy = "unknown"
			case "null-rows":
				v.Rows = nil
			case "future-start":
				v.Rows[0].Start += 1000
				v.Rows[0].End += 1000
			case "duplicate-object":
				v.Rows[1].ObjectID = v.Rows[0].ObjectID
			case "duplicate-address":
				v.Rows[1].IP = v.Rows[0].IP
			case "mapped-address":
				v.Rows[1].IP = "::ffff:127.0.0.82"
			}
			raw, _ := json.Marshal(v)
			if kind == "missing-flag" {
				raw = []byte(strings.Replace(string(raw), `,"restored":true`, "", 1))
			}
			if kind == "null-flag" {
				raw = []byte(strings.Replace(string(raw), `"restored":true`, `"restored":null`, 1))
			}
			if kind == "unknown-field" {
				raw = []byte(strings.Replace(string(raw), `"format":1`, `"format":1,"unknown":0`, 1))
			}
			if kind == "duplicate-field" {
				raw = []byte(strings.Replace(string(raw), `"format":1`, `"format":1,"format":1`, 1))
			}
			if _, err := decode(raw); err == nil {
				t.Fatal("unknown current metadata admitted", kind)
			}
		})
	}
	for _, kind := range []string{"missing", "rounded", "extended", "count", "not-banned", "not-restored"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionCurrentTicketMetadata
			json.Unmarshal(encoded, &v)
			switch kind {
			case "missing":
				v.Rows = v.Rows[1:]
			case "rounded":
				v.Rows[0].Start = math.Round(v.Rows[0].Start)
				v.Rows[0].End = v.Rows[0].Start + float64(v.Rows[0].Duration)
			case "extended":
				v.Rows[0].Duration += 60
				v.Rows[0].End += 60
			case "count":
				v.Rows[0].Count++
			case "not-banned":
				v.Rows[0].Banned = false
			case "not-restored":
				v.Rows[0].Restored = false
			}
			raw, _ := json.Marshal(v)
			now, err := decode(raw)
			if err != nil {
				t.Fatal("valid metadata shape rejected before comparison", err)
			}
			if _, _, err := compareIntrusionCurrentOriginalTickets(now, original); err == nil {
				t.Fatal("original scalar drift admitted", kind)
			}
		})
	}
	old := original
	old.Rows = append([]intrusionStartupBoundHandoffRow{}, original.Rows...)
	old.Rows[0].Start -= 1000
	old.Rows[0].End -= 1000
	if n, expired, err := compareIntrusionCurrentOriginalTickets(observed, old); err != nil || n != 1 || expired != 1 {
		t.Fatal("natural expiry not distinguished", n, expired, err)
	}
}

func TestIntrusionCurrentTicketProbeActualDebianABI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	code := "__name__='panel_current_ticket_component'\n" + intrusionCurrentTicketProbeScript + "\n" + intrusionCurrentTicketProbeNativeTest
	cmd := exec.CommandContext(ctx, "/usr/bin/python3.11", "-I", "-B", "-c", code, t.TempDir())
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("actual private stock ABI: %v\n%s", err, raw)
	}
	var proof struct {
		Passed bool `json:"passed"`
		Frames []struct {
			Raw    string `json:"raw"`
			Window struct {
				WallBefore int64 `json:"wall_before"`
				WallAfter  int64 `json:"wall_after"`
				BootBefore int64 `json:"boot_before"`
				BootAfter  int64 `json:"boot_after"`
			} `json:"window"`
		} `json:"frames"`
		Originals []intrusionStartupHandoffRow `json:"originals"`
		Captured  float64                      `json:"captured_at"`
	}
	if err = json.Unmarshal(raw, &proof); err != nil || !proof.Passed || len(proof.Frames) != 2 {
		t.Fatalf("actual private receipt: %v\n%s", err, raw)
	}
	for i, frame := range proof.Frames {
		var actual intrusionCurrentTicketMetadata
		if err = json.Unmarshal([]byte(frame.Raw), &actual); err != nil {
			t.Fatal(err)
		}
		manager := intrusionRejoinManagerIdentity{"fail2ban.service", strconv.FormatUint(uint64(actual.PID), 10), strconv.FormatUint(actual.Start, 10), core.ID(), "/system.slice/fail2ban.service"}
		window := intrusionCurrentTicketWindow{frame.Window.WallBefore, frame.Window.WallAfter, frame.Window.BootBefore, frame.Window.BootAfter}
		current, err := decodeIntrusionCurrentTicketMetadata([]byte(frame.Raw), []string{"11111111111111111111111111111111", "22222222222222222222222222222222"}[i], manager, actual.Boot, actual.NetNS, window)
		if err != nil {
			t.Fatal("actual cross-language metadata", err)
		}
		capsule := intrusionStartupHandoffCapsule{Format: 1, CapturedAt: proof.Captured, Rows: []intrusionStartupBoundHandoffRow{}}
		for _, original := range proof.Originals {
			capsule.Rows = append(capsule.Rows, intrusionStartupBoundHandoffRow{original, core.Hash("private synthetic original, not a product capsule")})
		}
		matched, expired, err := compareIntrusionCurrentOriginalTickets(current, capsule)
		if err != nil || matched != 2 || expired != 0 {
			t.Fatal("actual float/count comparison", matched, expired, err)
		}
	}
	t.Logf("actual-stock-dispatcher-private-receipt=%s", raw)
}
