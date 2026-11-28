//go:build linux

package executor

import (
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

func intrusionLegacyObservationFixture(t *testing.T) intrusionLegacyActionObservation {
	t.Helper()
	values, err := intrusionStockLegacyValues([]int{22, 2882}, "<known/chain>")
	if err != nil {
		t.Fatal(err)
	}
	values["banEpoch"] = "0"
	keys := []string{"ESCAPE_CRE", "ESCAPE_VN_CRE"}
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return intrusionLegacyActionObservation{Format: 1, PID: "123", ProcessStart: "1000", Version: "1.0.2", Actions: []string{intrusionLegacyAction}, Recipe: intrusionActionRecipe{Format: 1, Action: intrusionLegacyAction, Properties: keys, Values: values}}
}

func TestIntrusionLegacyActionRequiresEveryExactStockProperty(t *testing.T) {
	base := intrusionLegacyObservationFixture(t)
	encode := func(v intrusionLegacyActionObservation) []byte { b, _ := json.Marshal(v); return b }
	if _, err := intrusionLegacyActionDecode(encode(base), "123", "1000"); err != nil {
		t.Fatal(err)
	}
	for key := range base.Recipe.Values {
		t.Run(key, func(t *testing.T) {
			for _, remove := range []bool{false, true} {
				v := intrusionLegacyObservationFixture(t)
				if remove {
					delete(v.Recipe.Values, key)
				} else {
					v.Recipe.Values[key] += "; private-untrusted-command"
				}
				if _, err := intrusionLegacyActionDecode(encode(v), "123", "1000"); err == nil || strings.Contains(err.Error(), "private-untrusted-command") {
					t.Fatal("different or missing recipe accepted/leaked", key, err)
				}
			}
		})
	}
	for _, change := range []func(*intrusionLegacyActionObservation){
		func(v *intrusionLegacyActionObservation) { v.PID = "124" },
		func(v *intrusionLegacyActionObservation) { v.ProcessStart = "1001" },
		func(v *intrusionLegacyActionObservation) { v.Version = "1.2.0" },
		func(v *intrusionLegacyActionObservation) { v.Actions = []string{"nftables", intrusionLegacyAction} },
		func(v *intrusionLegacyActionObservation) { v.Actions = []string{intrusionLegacyAction, "mail"} },
		func(v *intrusionLegacyActionObservation) {
			v.Recipe.Properties = append(v.Recipe.Properties, "actionprolong")
		},
		func(v *intrusionLegacyActionObservation) { v.Recipe.Values["actionprolong"] = "" },
		func(v *intrusionLegacyActionObservation) { v.Recipe.Values["banEpoch"] = "00" },
	} {
		v := intrusionLegacyObservationFixture(t)
		change(&v)
		if _, err := intrusionLegacyActionDecode(encode(v), "123", "1000"); err == nil {
			t.Fatal("unbound or unknown observation accepted")
		}
	}
	base.Actions = append(base.Actions, "nftables")
	if _, err := intrusionLegacyActionDecode(encode(base), "123", "1000"); err != nil {
		t.Fatal("read-only staged observation rejected", err)
	}
	for _, raw := range []string{string(encode(base)) + "{}", strings.Replace(string(encode(base)), `"format":1`, `"format":1,"unknown":1`, 1), strings.Replace(string(encode(base)), `"format":1`, `"format":1,"format":1`, 1), strings.Repeat(" ", 24<<10) + string(encode(base))} {
		if _, err := intrusionLegacyActionDecode([]byte(raw), "123", "1000"); err == nil {
			t.Fatal("unbounded/partial/extra fields accepted")
		}
	}
}

func TestIntrusionLegacyActionReaderUsesFixedInspectionAndStopsOnFailure(t *testing.T) {
	fixture := intrusionLegacyObservationFixture(t)
	raw, _ := json.Marshal(fixture)
	s := New(Config{})
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("ordinary runner used")
		return "", nil
	}
	calls := 0
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 8*time.Second || name != "/usr/bin/python3" || !slices.Equal(args, []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript, "123", "legacy-action"}) {
			t.Fatal("unexpected/nonfinite read")
		}
		return string(raw), nil
	}
	if _, err := s.readIntrusionLegacyAction(context.Background(), "123", "1000"); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		calls++
		return "private stdout", errors.New("private failure")
	}
	if _, err := s.readIntrusionLegacyAction(context.Background(), "123", "1000"); err == nil || calls != 2 || strings.Contains(err.Error(), "private") {
		t.Fatal("failure retried or leaked", err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.readIntrusionLegacyAction(ctx, "123", "1000"); err == nil || calls != 2 {
		t.Fatal("cancelled check executed", err, calls)
	}
}

func TestOwnedM487Debian12LegacyActionRead(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M487_LEGACY") != "debian12-private-legacy-action-readonly" {
		t.Skip("explicit owned Debian12 legacy observation only")
	}
	base := "/var/lib/panel-m399-qa/m487-native-legacy-v1"
	host, hostErr := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if hostErr != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("original owned host/boot/base not verified")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("namespace not bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M486_F2B_PID"), os.Getenv("PANEL_OWNED_M486_F2B_START")
	s := New(Config{})
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("ordinary runner/PID adapter used")
		return "", nil
	}
	inspect := s.Config.Inspect
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		raw, err := inspect(ctx, name, args...)
		if err == nil && len(args) == 6 && args[5] == "legacy-action" {
			if e := os.WriteFile(filepath.Join(base, "legacy-action-original.json"), []byte(raw), 0600); e != nil {
				t.Fatal(e)
			}
		}
		return raw, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	legacy, err := s.readIntrusionLegacyAction(ctx, pid, start)
	if err != nil || !slices.Equal(legacy.Actions, []string{intrusionLegacyAction}) {
		t.Fatal("actual complete legacy read failed", err)
	}
	ports, err := intrusionLegacyRecipeValidate(legacy.Recipe)
	if err != nil || !slices.Equal(ports, []int{2882}) {
		t.Fatal("actual legacy ports differ", err)
	}
	rows, err := s.readIntrusionLiveBans(ctx, pid, start)
	if err != nil || len(rows) != 1 || rows[0].Duration != 600 || rows[0].Address.String() != "127.0.0.3" {
		t.Fatal("actual live ticket not preserved", err)
	}
	proof := map[string]any{"passed": true, "actual_complete_legacy_read": true, "property_count": len(legacy.Recipe.Properties), "value_count": len(legacy.Recipe.Values), "process_start": start, "PID": pid, "no_PID_adapter": true, "normal_installed_acceptance": false}
	raw, _ := json.MarshalIndent(proof, "", "  ")
	if err := os.WriteFile(filepath.Join(base, "native-go-result.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
