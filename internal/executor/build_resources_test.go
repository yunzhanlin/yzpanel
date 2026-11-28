package executor

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRuntimeBuildBudgetFitsManagedUnit(t *testing.T) {
	data, err := os.ReadFile("../../dev/panel-install@.service")
	if err != nil {
		t.Fatal(err)
	}
	var unitBudget time.Duration
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "TimeoutStartSec=") {
			minutes, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(line, "TimeoutStartSec="), "min"))
			if err != nil {
				t.Fatal("managed install deadline must be explicit minutes", err)
			}
			unitBudget = time.Duration(minutes) * time.Minute
		}
	}
	for _, family := range []string{"php", "nginx", "apache", "mysql", "mariadb", "redis", "node"} {
		budget := runtimeBuildTimeout(family)
		if budget <= 0 || budget > 4*time.Hour || unitBudget < budget+10*time.Minute {
			t.Fatalf("%s build budget %s must fit bounded service deadline %s with cleanup time", family, budget, unitBudget)
		}
		if family == "php" {
			if budget < 3*time.Hour {
				t.Fatal("small-server PHP build must have more than the old two-hour service limit")
			}
		} else if budget != 110*time.Minute {
			t.Fatalf("unrelated %s installer budget changed: %s", family, budget)
		}
	}
}

func TestBuildJobsRespectSmallServers(t *testing.T) {
	for _, x := range []struct {
		cpu  int
		free uint64
		want int
	}{{1, 8 << 30, 1}, {16, 8 << 30, 4}, {4, 512 << 20, 1}, {8, 1 << 30, 1}, {8, 2 << 30, 3}, {0, 0, 1}} {
		if got := buildJobsFor(x.cpu, x.free); got != x.want {
			t.Fatalf("%+v: got %d", x, got)
		}
	}
	if got := memoryAvailable([]byte("MemTotal: 1000000 kB\nMemAvailable: 524288 kB\n")); got != 512<<20 {
		t.Fatal(got)
	}
}
