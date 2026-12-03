//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionCrossBootRestoresOriginalWithoutReusingKernelHandles(t *testing.T) {
	for _, scenario := range []string{"restore", "changed-limits", "changed-boot-policy", "changed-configuration"} {
		t.Run(scenario, func(t *testing.T) {
			s, lock, plan, raw, driver, answers := intrusionAdvanceFixtureWithSetup(t, func(s *Service, p *intrusionJournalPlan) {
				intrusionInstallFixtureSetup(t, s, p)
				p.TargetPorts = []int{22}
				p.TargetSettings = map[string]int{"max_retry": 4, "find_time_minutes": 11, "ban_time_minutes": 60}
				if scenario == "changed-limits" {
					p.TargetSettings["ban_time_minutes"] = 61
				}
			})
			ctx := context.Background()
			if err := s.intrusionJournalWriteFile(ctx, lock, plan, raw, 0, "committed"); err != nil {
				t.Fatal(err)
			}
			lock.Close()
			boot := s.systemPath("/proc/sys/kernel/random/boot_id")
			if err := os.Remove(boot); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(boot, []byte("22222222-3333-4444-5555-666666666666\n"), 0444); err != nil {
				t.Fatal(err)
			}
			answers["/usr/sbin/sshd -T"] = "port 22\npasswordauthentication no\n"
			answers["/usr/bin/ss -H -ltnp"] = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=663,fd=6))\n"
			answers["/usr/bin/fail2ban-client get sshd process-start"] = "20000\n"
			answers["/usr/bin/fail2ban-client get sshd maxretry"] = "4\n"
			answers["/usr/bin/fail2ban-client get sshd findtime"] = "660\n"
			// A new kernel may assign different handles to the same protection.
			key := "/usr/sbin/nft -j list table inet f2b-table"
			answers[key] = strings.ReplaceAll(answers[key], `"handle":4`, `"handle":74`)
			switch scenario {
			case "changed-limits":
				answers["/usr/bin/fail2ban-client get sshd bantime"] = "3660\n"
			case "changed-boot-policy":
				answers[key] = intrusionInspectionKernelFixture(t, []int{2882})
			case "changed-configuration":
				if err := os.WriteFile(s.systemPath("/etc/fail2ban/jail.d/external.local"), []byte("# foreign\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			// The driver checks the exact PID, start ticks and scalar CAS args.
			// Its original fixture has the same PID, but a different start time.
			run := s.Config.Run
			s.Config.Run = func(ctx context.Context, program string, args ...string) (string, error) {
				if program != "/usr/bin/python3" || len(args) != 10 || args[3] != intrusionScalarMutationScript {
					return run(ctx, program, args...)
				}
				if args[4] != "123" || args[9] != "20000" || args[6] != "-" {
					t.Fatal("cross-boot scalar reused the old process lifetime")
				}
				change := intrusionScalarChange{Key: args[5], From: args[7], To: args[8]}
				name := "/usr/bin/fail2ban-client get sshd " + change.Key
				if answers[name] != change.From+"\n" {
					t.Fatal("missing scalar compare")
				}
				answers[name] = change.To + "\n"
				driver.Scalars = append(driver.Scalars, change)
				out, err := json.Marshal(intrusionScalarMutationReceipt{Format: 1, PID: args[4], StartTicks: args[9], Field: change.Key, Action: "-", From: change.From, To: change.To, Applied: true})
				return string(out), err
			}
			view, err := s.inspectIntrusionWorkspace(ctx)
			if err != nil || view.Pending == nil || view.Pending.RecoveryPermitted != (scenario == "restore") {
				t.Fatalf("unexpected new-boot workspace: %+v, %v", view.Pending, err)
			}
			if view.Pending.Reboot == nil {
				t.Fatal("cross-boot workspace omitted its independent read-only comparison")
			}
			job := core.ID()
			settings := map[string]any{"transaction_id": plan.ID, "plan_sha256": hardeningJournalDigest(raw)}
			recover := func() error {
				return s.recoverIntrusionOperation(context.WithValue(ctx, intrusionJobContextKey{}, job), settings, func(string) {})
			}
			err = recover()
			if scenario != "restore" {
				_, current, readErr := s.intrusionJournalPending()
				if err == nil || readErr != nil || string(current) != string(raw) || len(driver.Scalars) != 0 {
					t.Fatal("unexpected write or original record loss", err, readErr)
				}
				return
			}
			if err != nil || len(driver.Scalars) != 2 || driver.Checks != 0 || driver.Applies != 0 || len(driver.Templates) != 0 {
				t.Fatal("cross-boot restoration did not close with numeric changes only", driver, err)
			}
			receipt, err := s.intrusionJobReceipt(plan.ID)
			if err != nil || receipt.State != "rolled_back" || receipt.PlanSHA256 != settings["plan_sha256"] {
				t.Fatal("original receipt missing", receipt, err)
			}
			if _, _, err = s.intrusionJournalPending(); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("original pending was not closed", err)
			}
			if err = recover(); err != nil || len(driver.Scalars) != 2 {
				t.Fatal("known recovery replayed scalar changes", err)
			}
		})
	}
}
