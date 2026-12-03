package core

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func openTestPlatformHostAlert(t *testing.T, a *Server, actor identity, installation, host string) platformResourceAlert {
	t.Helper()
	ctx := context.Background()
	tx, err := a.Store.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	sha, err := platformResourceHostSHA(ctx, tx, host)
	tx.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	in := platformResourceRuleInput{Host: host, HostSHA: sha, Metric: "cpu", Threshold: 90, Hold: 30, Enabled: true}
	if err := a.Store.savePlatformResourceRule(ctx, actor, installation, in, false); err != nil {
		t.Fatal(err)
	}
	rules, err := a.Store.platformResourceRules(ctx, installation, platformResourceMetrics{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.Host == host {
			now := time.Now().Unix()
			if err := a.Store.evaluatePlatformResource(ctx, installation, rule, now-30, now-30, nullable(98)); err != nil {
				t.Fatal(err)
			}
			if err := a.Store.evaluatePlatformResource(ctx, installation, rule, now, now, nullable(95)); err != nil {
				t.Fatal(err)
			}
			return platformHostAlertHistory(t, a, installation)[host]
		}
	}
	t.Fatal("new resource rule missing")
	return platformResourceAlert{}
}

func platformHostAlertHistory(t *testing.T, a *Server, installation string) map[string]platformResourceAlert {
	t.Helper()
	alerts, err := a.Store.platformResourceHistory(context.Background(), installation, platformResourceHistoryQuery{}, platformResourceMetrics{})
	if err != nil {
		t.Fatal(err)
	}
	history := make(map[string]platformResourceAlert, len(alerts))
	for _, alert := range alerts {
		history[alert.Host] = alert
	}
	return history
}

func TestPlatformResourceHostChangePreservesAndClosesActualAlerts(t *testing.T) {
	for _, change := range []string{"same", "replace-url", "rotate-token", "remove"} {
		t.Run(change, func(t *testing.T) {
			a, actor := platformTransactionFixture(t)
			ctx := context.Background()
			installation := ID()
			other := AppModuleInput{ResourceID: "other-host", URL: "https://other.example.invalid", Token: strings.Repeat("2", 64)}
			if _, err := a.platformOperation(ctx, actor, "add", other); err != nil {
				t.Fatal(err)
			}
			first := openTestPlatformHostAlert(t, a, actor, installation, "owned-host")
			untouched := openTestPlatformHostAlert(t, a, actor, installation, other.ResourceID)
			if first.State != "active" || untouched.State != "active" {
				t.Fatal("fixture did not open both alerts")
			}
			in := platformInput(t, a, "add")
			in.URL = "https://original.example.invalid/"
			action := "add"
			switch change {
			case "replace-url":
				in.URL = "https://updated.example.invalid"
			case "rotate-token":
				in.Token = strings.Repeat("3", 64)
			case "remove":
				action = "remove"
			}
			beforeRules, err := a.Store.platformResourceRules(ctx, installation, platformResourceMetrics{})
			if err != nil {
				t.Fatal(err)
			}
			out, err := a.platformOperation(ctx, actor, action, in)
			if err != nil {
				t.Fatal(err)
			}
			after := platformHostAlertHistory(t, a, installation)
			if after[other.ResourceID] != untouched {
				t.Fatal("unrelated host alert changed", after)
			}
			if change == "same" {
				if after[in.ResourceID] != first || out.(map[string]any)["expected_sha"] != in.ExpectedSHA {
					t.Fatal("equivalent host submission replaced its registration or alert", after)
				}
			} else {
				closed := after[in.ResourceID]
				if closed.State != "retired" || closed.ClosedAt < first.OpenedAt {
					t.Fatalf("old host still appears active: %+v", closed)
				}
				closed.State, closed.ClosedAt = first.State, first.ClosedAt
				if closed != first {
					t.Fatal("original alert identity, threshold, peak or start changed")
				}
			}
			rules, err := a.Store.platformResourceRules(ctx, installation, platformResourceMetrics{})
			if err != nil || !reflect.DeepEqual(beforeRules, rules) {
				t.Fatal("registration action destroyed original rule or sample evidence", rules, err)
			}
		})
	}
}

func TestPlatformResourceRemovedRegistrationRequiresExplicitRebind(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	s, ctx := a.Store, context.Background()
	installation := ID()
	original := openTestPlatformHostAlert(t, a, actor, installation, "owned-host")
	rules, err := s.platformResourceRules(ctx, installation, platformResourceMetrics{})
	if err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	oldRule := rules[0]
	in := platformInput(t, a, "remove")
	if _, err := a.platformOperation(ctx, actor, "remove", in); err != nil {
		t.Fatal(err)
	}
	in.ExpectedSHA = ""
	fresh, err := a.platformOperation(ctx, actor, "add", in)
	if err != nil {
		t.Fatal(err)
	}
	newPin := fresh.(map[string]any)["expected_sha"].(string)
	if newPin == oldRule.HostSHA {
		t.Fatal("reused host ID inherited previous registration identity")
	}
	now := time.Now().Unix()
	for _, stamp := range []int64{now, now + 30} {
		if err := s.evaluatePlatformResource(ctx, installation, oldRule, stamp, stamp, nullable(99)); err != nil {
			t.Fatal(err)
		}
	}
	originalClosed := platformHostAlertHistory(t, a, installation)["owned-host"]
	if originalClosed.ID != original.ID || originalClosed.State != "retired" || originalClosed.Peak != 98 {
		t.Fatal("late worker sample changed old alert", originalClosed)
	}
	proposal := oldRule.platformResourceRuleInput
	proposal.HostSHA = newPin
	if err := s.savePlatformResourceRule(ctx, actor, installation, proposal, false); err != nil {
		t.Fatal(err)
	}
	rules, err = s.platformResourceRules(ctx, installation, platformResourceMetrics{})
	if err != nil || len(rules) != 1 || rules[0].HostSHA != newPin || rules[0].SampledAt != 0 {
		t.Fatal("rebind did not start with a new sample streak", rules, err)
	}
	for _, stamp := range []int64{now + 30, now + 60} {
		if err := s.evaluatePlatformResource(ctx, installation, rules[0], stamp, stamp, nullable(99)); err != nil {
			t.Fatal(err)
		}
	}
	alerts, err := s.platformResourceHistory(ctx, installation, platformResourceHistoryQuery{}, platformResourceMetrics{})
	if err != nil || len(alerts) != 2 || alerts[0].State != "active" || alerts[0].ID == original.ID || alerts[1] != originalClosed {
		t.Fatal("new alert and original finished evidence did not coexist", alerts, err)
	}
}

func TestPlatformResourceHostAlertRetirementRollsBackRegistration(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	installation := ID()
	want := openTestPlatformHostAlert(t, a, actor, installation, "owned-host")
	if _, err := a.Store.DB.Exec(`CREATE TRIGGER owned_host_alert_failure BEFORE UPDATE ON platform_resource_alerts
WHEN NEW.state='retired' BEGIN SELECT RAISE(ABORT,'owned-alert-test-fault'); END`); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"add", "remove"} {
		before := platformTables(t, a.Store)
		if _, err := a.platformOperation(context.Background(), actor, action, platformInput(t, a, action)); err == nil {
			t.Fatal("registration succeeded with its alert update rejected", action)
		}
		if !reflect.DeepEqual(before, platformTables(t, a.Store)) || platformHostAlertHistory(t, a, installation)["owned-host"] != want {
			t.Fatal("registration, alert or audit was partially committed", action)
		}
	}
}

func TestPlatformResourceMigrationClosesOnlyOrphanedOriginalAlerts(t *testing.T) {
	a, actor := platformTransactionFixture(t)
	ctx := context.Background()
	installation := ID()
	for _, host := range []string{"removed-host", "replaced-host"} {
		in := AppModuleInput{ResourceID: host, URL: "https://owned.example.invalid", Token: strings.Repeat("2", 64)}
		if _, err := a.platformOperation(ctx, actor, "add", in); err != nil {
			t.Fatal(err)
		}
		openTestPlatformHostAlert(t, a, actor, installation, host)
	}
	valid := openTestPlatformHostAlert(t, a, actor, installation, "owned-host")
	// Simulate records persisted by the previous production build.
	if _, err := a.Store.DB.Exec(`DELETE FROM app_platform_hosts WHERE id='removed-host';
UPDATE app_platform_hosts SET url='https://replaced.example.invalid' WHERE id='replaced-host'`); err != nil {
		t.Fatal(err)
	}
	if err := a.Store.migratePlatformResourceAlerts(); err != nil {
		t.Fatal(err)
	}
	after := platformHostAlertHistory(t, a, installation)
	if len(after) != 3 || after["owned-host"] != valid || after["removed-host"].State != "retired" || after["replaced-host"].State != "retired" {
		t.Fatalf("historical alert migration ended the wrong incident: %+v", after)
	}
	if err := a.Store.migratePlatformResourceAlerts(); err != nil {
		t.Fatal(err)
	}
	if current := platformHostAlertHistory(t, a, installation); !reflect.DeepEqual(current, after) {
		t.Fatal("migration rewrote previous closure or alert evidence")
	}
}
