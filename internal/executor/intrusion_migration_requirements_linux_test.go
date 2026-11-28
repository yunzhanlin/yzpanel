//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestIntrusionMigrationRequirementsReadOnlyAndFailures(t *testing.T) {
	for _, scenario := range []string{"complete", "configuration", "kernel", "boot-changed", "cancelled", "managed-startup", "startup-file", "startup-changed", "startup-pid", "startup-query"} {
		t.Run(scenario, func(t *testing.T) {
			s, exclusive, plan, _, calls := intrusionBackendKernelFixture(t)
			exclusive.Close()
			lock, err := s.intrusionObservationLock()
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			for _, name := range append([]string{intrusionStartupVendor}, intrusionStartupPrograms...) {
				file := s.systemPath("/" + name)
				if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
					t.Fatal(err)
				}
				body, mode := []byte("inert private fixture\n"), os.FileMode(0755)
				if name == intrusionStartupVendor {
					body, mode = []byte(intrusionStartupVendorFixture), 0644
				}
				if err := os.WriteFile(file, body, mode); err != nil {
					t.Fatal(err)
				}
			}
			inspect := s.Config.Inspect
			startupQueries := 0
			s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/systemctl" && slices.Equal(args, []string{"show", "fail2ban.service", "--all", intrusionStartupProperties}) {
					startupQueries++
					v := intrusionStartupPropertiesFixture()
					// Bind to the PID from the original legacy observation fixture.
					v["MainPID"] = plan.Observation.Legacy.PID
					// The invocation must remain the same across the paired read.
					v["InvocationID"] = strings.Repeat("b", 32)
					if scenario == "startup-query" {
						return "", errors.New("private startup query failure")
					}
					if scenario == "managed-startup" {
						v["DropInPaths"] = "/" + intrusionStartupDropIn
						v["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
					}
					if scenario == "startup-pid" {
						v["MainPID"] = "5678"
					}
					if scenario == "startup-changed" && startupQueries == 2 {
						v["InvocationID"] = strings.Repeat("c", 32)
					}
					return intrusionStartupPropertiesRaw(v), nil
				}
				return inspect(ctx, name, args...)
			}
			if scenario == "startup-file" {
				file := s.systemPath("/" + intrusionStartupLauncher)
				if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte("existing managed launcher\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			switch scenario {
			case "configuration":
				run := s.Config.Run
				s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
					if name == "/usr/sbin/sshd" {
						return "", errors.New("private source failure")
					}
					return run(ctx, name, args...)
				}
			case "kernel", "boot-changed":
				inspect := s.Config.Inspect
				s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
					if name == "/usr/sbin/nft" {
						if scenario == "kernel" {
							return "", errors.New("private kernel failure")
						}
						err := os.WriteFile(s.systemPath("/proc/sys/kernel/random/boot_id"), []byte("85bf00d0-f2cb-4233-aa9b-4a0438efec03\n"), 0600)
						if err != nil {
							t.Fatal(err)
						}
					}
					return inspect(ctx, name, args...)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			before := intrusionUpgradeInventory(t, s.Config.SecurityDir)
			out := s.inspectIntrusionMigration(ctx, lock)
			configuration := scenario != "configuration" && scenario != "boot-changed" && scenario != "cancelled"
			kernel := configuration && scenario != "kernel"
			if out.ConfigurationChecked != configuration || out.KernelChecked != kernel || out.StartupChecked == nil || *out.StartupChecked != (scenario == "complete") {
				t.Fatalf("%s: %+v", scenario, out)
			}
			if strings.Contains(out.Detail, "private") {
				t.Fatal("leaked raw inspector error")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
				t.Fatal("read changed security records")
			}
			if scenario == "complete" && calls["/usr/sbin/nft -j list ruleset"] != 2 {
				t.Fatal("missing paired kernel reads", calls)
			}
			if scenario == "complete" && startupQueries != 2 {
				t.Fatal("missing paired startup definition reads", startupQueries)
			}
			if _, err := os.Stat(filepath.Join(s.Config.SecurityDir, intrusionPendingName)); !os.IsNotExist(err) {
				t.Fatal("read published pending", err)
			}
		})
	}
}
