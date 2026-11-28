package executor

import "testing"

func TestCPUAccountingUsesKernelComponentsWithoutDoubleGuest(t *testing.T) {
	got, err := parseCPUAccounting("cpu 100 20 30 400 50 6 7 8 90 15\ncpu0 ignored")
	if err != nil || got != (cpuAccounting{Total: 621, Idle: 450, User: 120, System: 43}) {
		t.Fatalf("kernel fields changed or guest counted twice: %+v %v", got, err)
	}
	if got, err = parseCPUAccounting("cpu 0 0 0 0 0 0 0 0"); err != nil || got != (cpuAccounting{}) {
		t.Fatal("real zero counters must remain valid", got, err)
	}
}

func TestCPUAccountingRejectsIncompleteInvalidAndOverflowingCounters(t *testing.T) {
	for _, input := range []string{"", "cpu0 1 2 3 4 5 6 7 8", "cpu 1 2 3 4", "cpu 1 2 invalid 4 5 6 7 8", "cpu -1 2 3 4 5 6 7 8", "cpu 18446744073709551615 1 0 0 0 0 0 0"} {
		if _, err := parseCPUAccounting(input); err == nil {
			t.Fatalf("accepted unusable CPU counters %q", input)
		}
	}
}
