//go:build linux

package executor

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestMySQLStopReconcilesLostCommandResult(t *testing.T) {
	unit := mysqlUnit("8c30185ffe536f2d0649f3ae920e07ec")
	stopped := "MainPID=0\nControlPID=0\nId=" + unit +
		"\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\nJob=\n"
	lost := errors.New("systemctl killed before reply")
	for _, tc := range []struct {
		name      string
		out       string
		verifyErr error
		cancel    bool
		success   bool
	}{
		{name: "completed despite lost reply", out: stopped, success: true},
		{name: "still active", out: strings.Replace(stopped, "ActiveState=inactive", "ActiveState=active", 1)},
		{name: "still enabled", out: strings.Replace(stopped, "UnitFileState=disabled", "UnitFileState=enabled", 1)},
		{name: "job in progress", out: strings.Replace(stopped, "Job=", "Job=123", 1)},
		{name: "control process", out: strings.Replace(stopped, "ControlPID=0", "ControlPID=1", 1)},
		{name: "missing unit", out: strings.Replace(stopped, "LoadState=loaded", "LoadState=not-found", 1)},
		{name: "incomplete result", out: strings.Replace(stopped, "Job=\n", "", 1)},
		{name: "duplicate property", out: stopped + "Job=\n"},
		{name: "read failed", out: stopped, verifyErr: errors.New("manager unavailable")},
		{name: "request canceled", out: stopped, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			calls, notes := 0, 0
			run := func(_ context.Context, name string, args ...string) (string, error) {
				calls++
				if name != "/usr/bin/systemctl" {
					t.Fatalf("unexpected program %q", name)
				}
				if calls == 1 && slices.Equal(args, []string{"disable", "--now", unit}) {
					return "", lost
				}
				if calls == 2 && slices.Equal(args, []string{"show", "--all", "-p",
					"Id,LoadState,ActiveState,SubState,MainPID,ControlPID,UnitFileState,Job", "--", unit}) {
					return tc.out, tc.verifyErr
				}
				t.Fatalf("unexpected command %v", args)
				return "", nil
			}
			err := stopMySQLInstance(ctx, run, unit, func(string) { notes++ })
			if calls != 2 || (err == nil) != tc.success || (notes == 1) != tc.success {
				t.Fatalf("calls=%d notes=%d err=%v", calls, notes, err)
			}
			if !tc.success && !errors.Is(err, lost) {
				t.Fatalf("original command error lost: %v", err)
			}
		})
	}
}
