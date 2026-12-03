//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionRequirementsReadOnlyRuntimeAndPublicScope(t *testing.T) {
	for _, scenario := range []struct{ name, actions, state, code string }{
		{"supported", "nftables", "passed", "supported-runtime"},
		{"legacy", "iptables-multiport", "blocked", "legacy-iptables"},
		{"mixed", "iptables-multiport,nftables", "blocked", "unsupported-action"},
		{"custom", "custom", "blocked", "unsupported-action"},
		{"malformed", "nftables;nft", "unknown", "unverified"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			s, answers, calls := intrusionRuntimeFixture(t)
			answers["/usr/bin/fail2ban-client get sshd actions"] = "The jail sshd has the following actions:\n" + scenario.actions + "\n"
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/software/intrusion-prevention/requirements", nil))
			var out core.IntrusionRequirements
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.State != scenario.state || out.Code != scenario.code || out.CheckedAt == "" || *calls == 0 {
				t.Fatal(w.Code, w.Body.String(), *calls)
			}
			for _, private := range []string{"process_start", "maxretry", "f2b-table", "probe_sshd", "private backend", "Kernel", "127.0.0."} {
				if strings.Contains(w.Body.String(), private) {
					t.Fatal("private observation leaked", private)
				}
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("GET changed filesystem")
			}
		})
	}
}

func TestIntrusionRequirementsExplainsUnsupportedDaemonVersion(t *testing.T) {
	s, _, _ := intrusionRuntimeFixture(t)
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/fail2ban-client" && reflect.DeepEqual(args, []string{"get", "sshd", "process-start"}) {
			return "", errIntrusionLegacyFail2ban
		}
		return run(ctx, name, args...)
	}
	got := s.intrusionRequirements(context.Background())
	if got.State != "blocked" || got.Code != "unsupported-fail2ban-version" || got.Migration != nil || !strings.Contains(got.Detail, "0.11.2") {
		t.Fatal(got)
	}
}

func TestIntrusionRequirementsUnknownCannotBeClaimedAsCompatible(t *testing.T) {
	for _, scenario := range []string{"read-failed", "cancelled", "anchor-appeared", "pending"} {
		t.Run(scenario, func(t *testing.T) {
			s, answers, calls := intrusionRuntimeFixture(t)
			ctx := context.Background()
			if scenario == "read-failed" {
				answers["/usr/sbin/sshd -T"] = "ERROR"
			}
			if scenario == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if scenario == "anchor-appeared" {
				run := s.Config.Run
				changed := false
				s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
					if !changed {
						changed = true
						if err := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionMutationLockName), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					return run(ctx, name, args...)
				}
			}
			if scenario == "pending" {
				if err := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("original unknown pending"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			out := s.intrusionRequirements(ctx)
			if out.State != "unknown" || strings.Contains(out.Detail, "private") || strings.Contains(out.Detail, "backend error") {
				t.Fatal(out)
			}
			if scenario == "pending" || scenario == "cancelled" {
				if *calls != 0 {
					t.Fatal("unknown original reached host", *calls)
				}
			}
			if scenario != "anchor-appeared" && !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("failed observation changed state")
			}
		})
	}
}
