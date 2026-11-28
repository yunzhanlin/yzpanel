//go:build linux

package executor

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestMySQLRestoreEventsClosedStateAndNoForcedKill(t *testing.T) {
	for _, original := range []string{"ON", "OFF", "DISABLED"} {
		t.Run(original, func(t *testing.T) {
			state := original
			pending := 2
			mutations := []string{}
			query := func(ctx context.Context, sql string) (string, error) {
				if e := ctx.Err(); e != nil {
					return "", e
				}
				switch sql {
				case "SELECT @@GLOBAL.event_scheduler;\n":
					return state, nil
				case "SET GLOBAL event_scheduler=OFF;\n":
					state = "OFF"
					mutations = append(mutations, sql)
					return "", nil
				case "SET GLOBAL event_scheduler=ON;\n":
					state = "ON"
					mutations = append(mutations, sql)
					return "", nil
				case "SELECT @@GLOBAL.event_scheduler,(SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND='Connect');\n":
					if pending > 0 {
						pending--
						return state + "\t1", nil
					}
					return state + "\t0", nil
				}
				t.Fatalf("unexpected command or forced kill: %q", sql)
				return "", nil
			}
			if e := pauseAndDrainMySQLRestoreEvents(t.Context(), query, original); e != nil {
				t.Fatal(e)
			}
			if e := restoreMySQLRestoreEventState(t.Context(), query, original); e != nil || state != original {
				t.Fatal("original state not restored", e)
			}
			if original != "ON" && len(mutations) != 0 {
				t.Fatal("inactive/disabled original changed", mutations)
			}
			if original == "ON" && len(mutations) != 2 {
				t.Fatal("missing pause/restore", mutations)
			}
		})
	}
	for _, raw := range []string{"OFF\t-1", "OFF\t01", "OFF\t1\n0", "ON\t0", "DISABLED\t0", "OFF\t18446744073709551616", "OFF\t0\textra"} {
		t.Run("bad_"+strings.ReplaceAll(raw, "\n", "_"), func(t *testing.T) {
			if _, e := observeMySQLRestoreEventDrain(t.Context(), func(context.Context, string) (string, error) { return raw, nil }, "OFF"); e == nil {
				t.Fatal("unknown state/drain accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	if e := pauseAndDrainMySQLRestoreEvents(ctx, func(context.Context, string) (string, error) { called = true; return "", nil }, "ON"); !errors.Is(e, context.Canceled) || called {
		t.Fatal("canceled request changed scheduler", e)
	}
	for _, original := range []string{"", "ON;DROP", "on"} {
		if e := pauseAndDrainMySQLRestoreEvents(t.Context(), func(context.Context, string) (string, error) { t.Fatal("invalid state reached SQL"); return "", nil }, original); e == nil {
			t.Fatal("invalid state accepted")
		}
	}
	if e := restoreMySQLRestoreEventState(t.Context(), func(_ context.Context, sql string) (string, error) {
		if !strings.HasPrefix(sql, "SELECT") {
			t.Fatal("overrode unrelated scheduler change")
		}
		return "ON", nil
	}, "OFF"); e == nil {
		t.Fatal("external scheduler change ignored")
	}
}
