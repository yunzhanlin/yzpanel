package executor

import (
	"testing"
	"time"
)

func TestPHPWakeRequiresConsecutiveStableIdentity(t *testing.T) {
	start := time.Unix(1000, 0)
	p := &phpAcceptWakePolicy{}
	for _, step := range []struct {
		at   time.Duration
		id   string
		wake bool
	}{{0, "master1/socket1/binding1", false}, {999 * time.Millisecond, "master1/socket1/binding1", false}, {time.Second, "master2/socket1/binding1", false}, {2 * time.Second, "master2/socket2/binding1", false}, {3 * time.Second, "master2/socket2/binding2", false}, {4 * time.Second, "", false}, {5 * time.Second, "master2/socket2/binding2", false}, {6 * time.Second, "master2/socket2/binding2", true}} {
		if got := p.observe(step.id, start.Add(step.at)); got != step.wake {
			t.Fatalf("at %v wake=%v want=%v", step.at, got, step.wake)
		}
	}
}

func TestPHPWakeCooldownSurvivesHealthyMissingAndFailedObservations(t *testing.T) {
	start := time.Unix(1000, 0)
	p := &phpAcceptWakePolicy{}
	policies := map[string]*phpAcceptWakePolicy{"pool": p}
	p.observe("a", start)
	if !p.observe("a", start.Add(time.Second)) {
		t.Fatal("initial attempt missing")
	}
	// Empty or failed scans cannot turn a previous wake into a new allowance.
	for _, at := range []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second} {
		expirePHPWakeObservations(policies, nil, start.Add(at))
		if policies["pool"] != p || p.identity != "" {
			t.Fatal("cooldown erased or evidence retained")
		}
		if p.observe("b", start.Add(at)) || p.observe("b", start.Add(at+time.Second)) {
			t.Fatal("early repeated attempt")
		}
	}
	if p.observe("b", start.Add(30*time.Second)) {
		t.Fatal("cooldown shortened")
	}
	if !p.observe("b", start.Add(31*time.Second)) {
		t.Fatal("attempt not permitted after full cooldown")
	}
	expirePHPWakeObservations(policies, nil, start.Add(61*time.Second))
	if len(policies) != 0 {
		t.Fatal("expired identities accumulate")
	}
}

func TestPHPWakeMissingPollBreaksPairWithoutPriorAttempt(t *testing.T) {
	start := time.Unix(1000, 0)
	p := &phpAcceptWakePolicy{}
	p.observe("a", start)
	policies := map[string]*phpAcceptWakePolicy{"pool": p}
	expirePHPWakeObservations(policies, nil, start.Add(time.Second))
	if len(policies) != 0 {
		t.Fatal("incomplete pair retained")
	}
	p = &phpAcceptWakePolicy{}
	if p.observe("a", start.Add(2*time.Second)) {
		t.Fatal("missing observation counted as consecutive")
	}
}
