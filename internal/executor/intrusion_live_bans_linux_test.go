//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func intrusionLiveBanFrame(t *testing.T, rows []string) []byte {
	t.Helper()
	raw, err := json.Marshal(intrusionLiveBanWire{Format: 1, PID: "123", ProcessStart: "10000", Version: "1.0.2", Bans: rows})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIntrusionLiveBansDecodeKeepsOpaqueLabelsAndBoundedCurrentAddresses(t *testing.T) {
	rows := []string{"2001:db8::2 \t2026-11-01 01:59:55 + 600 = 2026-11-01 01:09:55", "127.0.0.3 \t2026-11-05 03:00:00 + -1 = 9999-12-31 23:59:59"}
	out, err := intrusionLiveBansDecode(intrusionLiveBanFrame(t, rows), "123", "10000")
	if err != nil || len(out) != 2 || out[0].Address.String() != "127.0.0.3" || out[0].Duration != -1 || out[1].StartLabel != "2026-11-01 01:59:55" || out[1].EndLabel != "2026-11-01 01:09:55" || out[1].Duration != 600 {
		t.Fatal(out, err)
	}
	// Labels straddle a possible DST fold: no UTC, remaining-time arithmetic
	// or synthesized replacement ticket is inferred from them.
	if !reflect.DeepEqual(rows, []string{"2001:db8::2 \t2026-11-01 01:59:55 + 600 = 2026-11-01 01:09:55", "127.0.0.3 \t2026-11-05 03:00:00 + -1 = 9999-12-31 23:59:59"}) {
		t.Fatal("caller evidence changed")
	}
	empty, err := intrusionLiveBansDecode(intrusionLiveBanFrame(t, []string{}), "123", "10000")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("known empty and unknown confused", empty, err)
	}
	large := make([]string, 512)
	for i := range large {
		large[i] = fmt.Sprintf("2001:db8:1234:5678:9abc:def0:1234:%x \t2026-11-05 03:00:00 + 600 = 2026-11-05 03:10:00", i+1)
	}
	raw := intrusionLiveBanFrame(t, large)
	if len(raw) <= 32<<10 {
		t.Fatal("fixture did not test separate larger read bound")
	}
	if out, err := intrusionLiveBansDecode(raw, "123", "10000"); err != nil || len(out) != 512 {
		t.Fatal("bounded live list truncated", len(out), err)
	}
}

func TestIntrusionLiveBansDecodeRejectsUnboundOrMalformedObservations(t *testing.T) {
	valid := "127.0.0.3 \t2026-11-05 03:00:00 + 600 = 2026-11-05 03:10:00"
	for _, bad := range []string{
		"127.0.0.3", strings.Replace(valid, " + 600 ", " + 0600 ", 1), strings.Replace(valid, " + 600 ", " + 0 ", 1),
		strings.Replace(valid, " + 600 ", " + -2 ", 1), strings.Replace(valid, " + 600 ", " + 9007199254740992 ", 1),
		strings.Replace(valid, "2026-11-05", "2026-02-30", 1), strings.Replace(valid, "2026-11-05", "0000-11-05", 1),
		strings.Replace(valid, "127.0.0.3", "::ffff:127.0.0.3", 1), strings.Replace(valid, "127.0.0.3", "fe80::1%eth0", 1),
		valid + "\n", valid + "\x00", strings.Replace(valid, " + 600 ", " + -1 ", 1),
	} {
		if _, err := intrusionLiveBansDecode(intrusionLiveBanFrame(t, []string{bad}), "123", "10000"); err == nil {
			t.Fatal("malformed observation accepted", bad)
		}
	}
	for _, rows := range [][]string{nil, {valid, valid}, make([]string, 513)} {
		if _, err := intrusionLiveBansDecode(intrusionLiveBanFrame(t, rows), "123", "10000"); err == nil {
			t.Fatal("missing/duplicate/over-cap list accepted")
		}
	}
	good := string(intrusionLiveBanFrame(t, []string{valid}))
	for _, raw := range []string{
		strings.Replace(good, `"pid":"123"`, `"pid":"124"`, 1), strings.Replace(good, `"process_start":"10000"`, `"process_start":"10001"`, 1),
		strings.Replace(good, `"version":"1.0.2"`, `"version":"1.2.0"`, 1), strings.Replace(good, `"format":1`, `"format":1,"format":1`, 1),
		strings.Replace(good, `"format":1`, `"format":1,"script":"unknown"`, 1), good + "{}", strings.Repeat(" ", 96<<10) + good,
	} {
		if _, err := intrusionLiveBansDecode([]byte(raw), "123", "10000"); err == nil {
			t.Fatal("unbound response accepted")
		}
	}
}

func TestIntrusionLiveBansReaderUsesOnlyFiniteInspectionWithoutFallback(t *testing.T) {
	calls := 0
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("ordinary command runner used for large live labels")
		return "", nil
	}})
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 8*time.Second || name != "/usr/bin/python3" || !slices.Equal(args, []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript, "123", "ban-timing"}) {
			t.Fatal("nonfinite or nonfixed read")
		}
		return string(intrusionLiveBanFrame(t, []string{})), nil
	}
	if rows, err := s.readIntrusionLiveBans(context.Background(), "123", "10000"); err != nil || rows == nil || calls != 1 {
		t.Fatal(rows, err, calls)
	}
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		calls++
		return "private backend sentinel", errors.New("private backend error")
	}
	if _, err := s.readIntrusionLiveBans(context.Background(), "123", "10000"); err == nil || strings.Contains(err.Error(), "sentinel") || strings.Contains(err.Error(), "backend error") || calls != 2 {
		t.Fatal("failed read retried or leaked", err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.readIntrusionLiveBans(ctx, "123", "10000"); err == nil || calls != 2 {
		t.Fatal("cancelled read executed", err, calls)
	}
	if _, err := s.readIntrusionLiveBans(context.Background(), "0123", "10000"); err == nil || calls != 2 {
		t.Fatal("noncanonical process executed", err, calls)
	}
}
