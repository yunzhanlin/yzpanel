//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionStartupHandoffCredentialProperties(t *testing.T) {
	plan := intrusionStartupPlan{Format: 3, HandoffRoot: "/var/lib/panel", ID: core.ID(), Attempt: core.ID()}
	stock := "{\"type\":\"a(ss)\",\"data\":[]}\n{\"type\":\"a(ss)\",\"data\":[]}\n{\"type\":\"a(say)\",\"data\":[]}\n{\"type\":\"a(say)\",\"data\":[]}\n"
	path := plan.handoffDirectory() + "/capsule.json"
	owned := strings.Replace(stock, "[]", "[[\"panel-ticket-handoff\",\""+path+"\"]]", 1)
	for _, tc := range []struct {
		name, kind, raw string
		ok              bool
	}{
		{"stock", "stock", stock, true},
		{"owned", "owned", owned, true},
		{"wrong-owner-image", "owned", stock, false},
		{"wrong-capsule", "owned", strings.Replace(owned, path, "/wrong/capsule.json", 1), false},
		{"unknown-signature", "stock", strings.Replace(stock, "a(say)", "a(ss)", 1), false},
		{"foreign-credential", "owned", strings.Replace(owned, "\"data\":[]", "\"data\":[[\"foreign\",\"/other\"]]", 1), false},
		{"duplicate-property-field", "stock", strings.Replace(stock, "\"data\":[]", "\"data\":[],\"data\":[]", 1), false},
		{"truncated", "stock", stock[:strings.Index(stock, "\n")], false},
		{"extra", "stock", stock + stock, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			s := New(Config{Run: func(_ context.Context, program string, args ...string) (string, error) {
				count++
				if program != "/usr/bin/busctl" || !slices.Equal(args, []string{"--system", "--json=short", "get-property", ":1.7",
					intrusionStartupSystemdUnit, intrusionStartupSystemd + ".Service", "LoadCredential", "LoadCredentialEncrypted", "SetCredential", "SetCredentialEncrypted"}) {
					t.Fatalf("unexpected property call %s %v", program, args)
				}
				return tc.raw, nil
			}})
			err := s.requireStartupHandoffCredentials(context.Background(), ":1.7", &plan, tc.kind)
			if (err == nil) != tc.ok || count != 1 {
				t.Fatalf("calls=%d err=%v", count, err)
			}
		})
	}
}

func TestIntrusionStartupHandoffPlan(t *testing.T) {
	_, _, g, v := intrusionStartupFixture(t)
	g.Startup = &v
	old, err := intrusionBackendGuardEncode(g)
	if err != nil || bytes.Contains(old, []byte("handoff_root")) {
		t.Fatal("old startup wire shape changed", err)
	}
	if _, err = intrusionBackendGuardDecode(old); err != nil {
		t.Fatal("old startup guard no longer readable", err)
	}
	g = intrusionStartupProtectedFixtureGuard(t, g)
	v.Format, v.HandoffRoot = 2, "/etc/panel/security-apps"
	v, err = intrusionStartupDerive(g, v)
	if err != nil {
		t.Fatal(err)
	}
	g.Startup = &v
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := intrusionBackendGuardDecode(raw)
	if err != nil {
		t.Fatal("new guard did not round trip", err)
	}
	launcher, dropin := string(loaded.Startup.Files[0].After.Data), string(loaded.Startup.Files[1].After.Data)
	if strings.Count(launcher, "if __name__ == \"__main__\":") != 1 ||
		!strings.Contains(launcher, "claim_startup_ticket_handoff(\""+v.handoffDirectory()+"\"") ||
		!strings.Contains(dropin, "LoadCredential=panel-ticket-handoff:"+v.handoffDirectory()+"/capsule.json\nRestart=no\n") {
		t.Fatal("one-use launcher and credential do not bind the original task")
	}
	stock := intrusionStartupDefinitionProperties(v.Properties)
	owned := strings.NewReplacer(
		"DropInPaths=\n", "DropInPaths=/"+intrusionStartupDropIn+"\n",
		"Restart=on-failure\n", "Restart=no\n",
		"ExecStart="+v.Properties["ExecStart"], "ExecStart="+intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher),
	).Replace(stock)
	for _, tc := range []struct {
		raw, kind string
	}{
		{stock, "stock"}, {owned, "owned"},
		{strings.Replace(owned, "Restart=no\n", "Restart=on-failure\n", 1), ""},
		{owned + "Restart=no\n", ""},
		{strings.Replace(owned, "/"+intrusionStartupDropIn+"\n", "/"+intrusionStartupDropIn+" /etc/foreign.conf\n", 1), ""},
	} {
		view, err := intrusionStartupDecodePlanDefinition(tc.raw, &v)
		if (err == nil) != (tc.kind != "") || err == nil && (view.Kind != tc.kind || view.Raw != tc.raw) {
			t.Fatalf("unexpected definition view %q: %v", view.Kind, err)
		}
	}
	for _, root := range []string{"/tmp/%n", "/tmp/../other", "/tmp//other", "/tmp/a b"} {
		changed := v
		changed.HandoffRoot = root
		if _, err = intrusionStartupDerive(g, changed); err == nil {
			t.Fatalf("accepted unsafe credential path %q", root)
		}
	}
}

func TestIntrusionStartupHandoffLedger(t *testing.T) {
	c, s, g, _ := intrusionStartupFilesFixtureWithProtection(t, true)
	g.Startup.Format, g.Startup.HandoffRoot = 2, s.Config.SecurityDir
	c.g = g
	c.guard, _ = intrusionBackendGuardEncode(g)
	ledger, err := os.OpenRoot(c.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	handoff, _, err := intrusionBackendOpenPrivate(ledger, intrusionStartupHandoffDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.Close()
	scope := intrusionStartupHandoffIdentity(g, c.guard, core.Hash("model"), core.Hash("origin"))
	capsule := intrusionStartupHandoffCapsule{Format: 1, Scope: scope, CapturedAt: 1794410400.125}
	capsule.Rows = []intrusionStartupBoundHandoffRow{}
	raw, err := json.Marshal(capsule)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := intrusionStartupHandoffIntent(scope, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendExclusiveWrite(handoff, "intent.json", intent); err != nil {
		t.Fatal(err)
	}
	if _, err = c.readStartupHandoff(ledger, false); err != nil {
		t.Fatal("unpublished partial evidence blocked stock recovery", err)
	}
	if _, err = c.readStartupHandoff(ledger, true); err == nil {
		t.Fatal("load intent accepted missing capsule")
	}
	if err = intrusionBackendExclusiveWrite(handoff, "capsule.json", raw); err != nil {
		t.Fatal(err)
	}
	if digest, err := c.readStartupHandoff(ledger, true); err != nil || digest != hardeningJournalDigest(raw) {
		t.Fatal("did not verify original complete custody", err)
	}
	if err = intrusionBackendExclusiveWrite(handoff, "restart.intent.json", nil); err != nil {
		t.Fatal(err)
	}
	for _, loaded := range []bool{false, true} {
		if _, err = c.readStartupHandoff(ledger, loaded); err == nil {
			t.Fatal("pre-switch recovery accepted even a partial restart intent")
		}
	}
}
