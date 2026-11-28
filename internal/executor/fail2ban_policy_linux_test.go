//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadSSHJailPolicyPreservesPermanentZeroAndUnknown(t *testing.T) {
	for _, tc := range []struct {
		name, ban       string
		failure         string
		permanentOrZero bool
	}{
		{"normal", "600\n", "", false}, {"permanent", "-1", "", true}, {"zero-duration", "0", "", true},
		{"bad-ban", "invalid", "", false}, {"overflow", "9007199254740992", "", false},
		{"command-error", "600", "bantime", false}, {"partial-window", "600", "findtime", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
				if name != "fail2ban-client" || len(args) != 3 || args[0] != "get" || args[1] != "sshd" {
					t.Fatal(name, args)
				}
				field := args[2]
				calls = append(calls, field)
				if field == tc.failure {
					return "", errors.New("unavailable")
				}
				switch field {
				case "maxretry":
					return "5", nil
				case "findtime":
					return "600", nil
				case "bantime":
					return tc.ban, nil
				}
				t.Fatal(field)
				return "", nil
			})
			j := core.Fail2banJail{Name: "sshd", CurrentlyBanned: 1, TotalBanned: 3, BannedIPs: []string{"192.0.2.1"}}
			s.readSSHJailPolicy(context.Background(), &j)
			if !reflect.DeepEqual(calls, []string{"maxretry", "findtime", "bantime"}) || j.CurrentlyBanned != 1 || j.TotalBanned != 3 || len(j.BannedIPs) != 1 || j.MaxRetry == nil || *j.MaxRetry != 5 {
				t.Fatal(j, calls)
			}
			failed := tc.failure != "" || tc.name == "bad-ban" || tc.name == "overflow"
			if (j.PolicyDetail != "") != failed {
				t.Fatal("policy uncertainty lost", j)
			}
			if tc.failure == "bantime" || tc.name == "bad-ban" || tc.name == "overflow" {
				if j.BanTimeSeconds != nil {
					t.Fatal("unknown ban became measured zero", j)
				}
			}
			if tc.permanentOrZero {
				if j.BanTimeSeconds == nil || (*j.BanTimeSeconds != -1 && *j.BanTimeSeconds != 0) {
					t.Fatal(j)
				}
			}
		})
	}
}

// Separate Python client startups can each finish promptly while their sum
// exceeds two seconds. A preceding read must not consume the next read's budget.
func TestSSHJailPolicyIndependentCommandBudgets(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var deadlines []time.Time
	var contexts []context.Context
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "fail2ban-client" || len(args) != 3 || args[0] != "get" || args[1] != "sshd" {
			t.Fatal(name, args)
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 5*time.Second {
			t.Fatal("unbounded command", deadline, ok)
		}
		deadlines = append(deadlines, deadline)
		contexts = append(contexts, ctx)
		timer := time.NewTimer(800 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			if args[2] == "maxretry" {
				return "5", nil
			}
			return "600", nil
		}
	})
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(parent, &j)
	if j.PolicyDetail != "" || j.MaxRetry == nil || *j.MaxRetry != 5 || j.FindTimeSeconds == nil || *j.FindTimeSeconds != 600 || j.BanTimeSeconds == nil || *j.BanTimeSeconds != 600 {
		t.Fatal("individually bounded reads lost daemon values", j)
	}
	if len(deadlines) != 3 || !deadlines[1].After(deadlines[0]) || !deadlines[2].After(deadlines[1]) {
		t.Fatal("reads shared a depleted deadline", deadlines)
	}
	for _, ctx := range contexts {
		if ctx.Err() == nil {
			t.Fatal("completed command context was not released")
		}
	}
}

func TestSSHJailPolicyAllowsSlowIndividualStartupWithinReadBudget(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	calls := 0
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		timer := time.NewTimer(2100 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			if args[2] == "maxretry" {
				return "5", nil
			}
			return "600", nil
		}
	})
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(parent, &j)
	if calls != 3 || j.PolicyDetail != "" || j.MaxRetry == nil || *j.MaxRetry != 5 || j.FindTimeSeconds == nil || *j.FindTimeSeconds != 600 || j.BanTimeSeconds == nil || *j.BanTimeSeconds != 600 {
		t.Fatal("bounded startup above two seconds discarded actual policy", calls, j)
	}
}

func TestSSHJailPolicyDoesNotStartLaterReadsAfterCallerCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		cancel()
		return "5", nil
	})
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(parent, &j)
	if calls != 1 || j.PolicyDetail == "" || j.FindTimeSeconds != nil || j.BanTimeSeconds != nil {
		t.Fatal("canceled caller continued policy reads", calls, j)
	}
}

func TestSSHJailPolicyHonorsEarlierCallerDeadline(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	deadline, _ := parent.Deadline()
	calls := 0
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		actual, ok := ctx.Deadline()
		if !ok || !actual.Equal(deadline) {
			t.Fatal("command extended the caller deadline", actual, deadline)
		}
		<-ctx.Done()
		return "", ctx.Err()
	})
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(parent, &j)
	if calls != 1 || j.PolicyDetail == "" || j.MaxRetry != nil || j.FindTimeSeconds != nil || j.BanTimeSeconds != nil {
		t.Fatal("unknown values became complete after caller timeout", calls, j)
	}
}

func TestFail2banPolicyReadCancelledAndNoInventedNumber(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := testService(t, func(ctx context.Context, name string, args ...string) (string, error) { return "", ctx.Err() })
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(ctx, &j)
	if j.MaxRetry != nil || j.FindTimeSeconds != nil || j.BanTimeSeconds != nil || !strings.Contains(j.PolicyDetail, "不完整") {
		t.Fatal(j)
	}
	for _, input := range []string{"", "0", "-1", "1.5", "NaN", "99999999999999999999999", "5\n6"} {
		if _, err := checkedFail2banPolicyNumber(input, 1); err == nil {
			t.Fatal(input)
		}
	}
}
