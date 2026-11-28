package nginxcontrol

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeControlWindowsCoverNestedWorkAndRemainBounded(t *testing.T) {
	if Validation <= 20*time.Second || Validation > time.Minute || Inspection < Validation+10*time.Second || Inspection >= 90*time.Second {
		t.Fatal("native validation is clipped by command or ordinary response limits")
	}
	if Restart < 95*time.Second || Restart > 2*time.Minute || Operation < Validation+Restart+Inspection || Operation > 5*time.Minute {
		t.Fatal("switch cannot cover preflight, managed unit startup and live proof")
	}
	if Recovery < Validation+Restart+45*time.Second || Recovery > 4*time.Minute || RollbackAttempt < RollbackLockWait+Recovery || RollbackUnit <= RollbackAttempt {
		t.Fatal("independent recovery is clipped by lock wait or unit termination")
	}
	if Response <= Operation+Recovery || Call <= Response || Call > 10*time.Minute || BootRecoveryUnit <= BootRecovery {
		t.Fatal("transport may disappear before bounded compensation finishes")
	}
}

func TestRenderedRecoveryUnitTemplatesOutliveTheirWholeAttempts(t *testing.T) {
	for name, expected := range map[string]time.Duration{"panel-nginx-rollback@.service": RollbackUnit, "panel-nginx-recovery.service": BootRecoveryUnit} {
		text, err := os.ReadFile(filepath.Join("..", "..", "dev", name))
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, line := range strings.Split(string(text), "\n") {
			value, ok := strings.CutPrefix(line, "TimeoutStartSec=")
			if !ok {
				continue
			}
			count++
			seconds, err := strconv.Atoi(value)
			if err != nil || time.Duration(seconds)*time.Second != expected {
				t.Fatal("installed recovery unit disagrees with its bounded native attempt", name, value)
			}
		}
		if count != 1 {
			t.Fatal("recovery unit has missing or duplicate start windows", name)
		}
	}
}
