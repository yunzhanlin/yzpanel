//go:build linux

package executor

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHardeningServiceDetailUsesExactReadOnlyCalls(t *testing.T) {
	const unit = "panel-qa.service"
	const status = "Id=" + unit + "\nDescription=Isolated fixture\nLoadState=loaded\nActiveState=active\nSubState=running\n" +
		"UnitFileState=transient\nMainPID=42\nInvocationID=11111111111111111111111111111111\nFragmentPath=/run/systemd/transient/panel-qa.service\n" +
		"DropInPaths=\nUser=\nResult=success\n"
	for _, scenario := range []struct {
		name        string
		changed     bool
		journalFail bool
	}{
		{name: "verified current service"},
		{name: "unavailable journal", journalFail: true},
		{name: "state changed", changed: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls []string
			reads := 0
			s := &Service{Config: Config{RunWait: func(_ context.Context, _ time.Duration, program string, args ...string) (string, error) {
				calls = append(calls, program)
				switch program {
				case "/usr/bin/systemctl":
					reads++
					if args[0] != "show" || !slices.Equal(args[len(args)-2:], []string{"--", unit}) {
						t.Fatal("systemctl read not confined to exact fixture", args)
					}
					if reads == 2 && scenario.changed {
						return strings.Replace(status, "MainPID=42", "MainPID=43", 1), nil
					}
					return status, nil
				case "/usr/bin/journalctl":
					if args[0] != "--unit="+unit {
						t.Fatal("journal is not restricted to the fixture", args)
					}
					if scenario.journalFail {
						return "", errors.New("unavailable")
					}
					return "fixture marker\n", nil
				default:
					t.Fatalf("unexpected native command %q", program)
					return "", nil
				}
			}}}
			result, err := s.readHardeningServiceDetail(t.Context(), unit)
			if !slices.Equal(calls, []string{"/usr/bin/systemctl", "/usr/bin/journalctl", "/usr/bin/systemctl"}) {
				t.Fatal("unexpected service read sequence", calls)
			}
			if scenario.changed {
				if err == nil {
					t.Fatal("accepted logs with a changed service identity")
				}
				return
			}
			if err != nil || !result.ValidFor(unit) || result.MainPID != 42 || result.Startup != "transient" {
				t.Fatalf("unexpected verified service result: %#v %v", result, err)
			}
			if scenario.journalFail && result.JournalState != "unavailable" || !scenario.journalFail && result.Journal != "fixture marker\n" {
				t.Fatal("journal state misreported")
			}
		})
	}
}
