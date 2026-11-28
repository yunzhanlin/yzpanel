package executor

import (
	"context"
	"strings"
	"testing"
)

func TestIntrusionInputRejectsUnrelatedMutationAndAmbiguousBatch(t *testing.T) {
	good := "replace rule inet f2b_table f2b_chain handle 5 tcp dport { 22, 2882 } ip saddr @addr4 drop\n"
	other := "replace rule inet f2b_table f2b_chain handle 6 tcp dport { 22, 2882 } ip6 saddr @addr6 reject with icmpv6 type port-unreachable\n"
	for _, input := range []string{good, other, good + other} {
		for _, args := range [][]string{{"-f", "-"}, {"-c", "-f", "-"}} {
			if err := validateIntrusionNftInput([]byte(input), "/usr/sbin/nft", args); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, input := range map[string]string{
		"flush": "flush ruleset\n", "injection": good + "flush ruleset\n", "missing-newline": strings.TrimSuffix(good, "\n"), "empty": "", "nul": good + "\x00", "oversize": strings.Repeat(good, 60),
		"repeated": good + good, "wrong-scope": good + strings.Replace(other, "f2b_table", "foreign", 1), "port-zero": strings.Replace(good, "22, 2882", "0", 1), "leading-zero": strings.Replace(good, "22, 2882", "022", 1), "unsorted": strings.Replace(good, "22, 2882", "2882, 22", 1), "port-overflow": strings.Replace(good, "22, 2882", "65536", 1), "handle-overflow": strings.Replace(good, "handle 5", "handle 18446744073709551616", 1), "family": strings.Replace(good, "drop", "reject with icmpv6 type port-unreachable", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := runIntrusionNftInput(context.Background(), []byte(input), "/usr/sbin/nft", "-f", "-"); err == nil {
				t.Fatal("invalid batch accepted")
			}
		})
	}
	for _, command := range []struct {
		name string
		args []string
	}{{"/bin/sh", []string{"-c", "true"}}, {"nft", []string{"-f", "-"}}, {"/usr/sbin/nft", []string{"-f", "/tmp/rules"}}, {"/usr/sbin/nft", []string{"-f", "-", "--echo"}}} {
		if _, err := runIntrusionNftInput(context.Background(), []byte(good), command.name, command.args...); err == nil {
			t.Fatal("unrelated command or option accepted")
		}
	}
}

func TestIntrusionInputCustomRunnerCannotFallThroughToHost(t *testing.T) {
	custom := func(context.Context, string, ...string) (string, error) {
		t.Fatal("unexpected custom invocation")
		return "", nil
	}
	if s := New(Config{Run: custom}); s.Config.RunInput == nil {
		t.Fatal("custom runner is missing a rejecting input adapter")
	} else if _, err := s.Config.RunInput(context.Background(), nil, "/usr/sbin/nft", "-f", "-"); err == nil {
		t.Fatal("custom runner acquired implicit native mutation")
	}
	if s := New(Config{}); s.Config.RunInput == nil {
		t.Fatal("default native input adapter missing")
	}
	called := 0
	s := New(Config{Run: custom, RunInput: func(context.Context, []byte, string, ...string) (string, error) { called++; return "owned", nil }})
	if out, err := s.Config.RunInput(context.Background(), nil, "fixture"); err != nil || out != "owned" || called != 1 {
		t.Fatal("explicit input adapter changed")
	}
}
