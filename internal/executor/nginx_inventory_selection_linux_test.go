//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/runtimecatalog"
	"os"
	"testing"
	"time"
)

func TestNginxInventorySelectionCannotAdvertisePendingOrDamagedGuard(t *testing.T) {
	for _, state := range []string{"pending", "committed", "rolled_back", "aborted"} {
		t.Run(state, func(t *testing.T) {
			s, _, path := nginxRecoveryFixture(t, state)
			pending, err := s.nginxInventorySelectionPending()
			if err != nil || pending != (state == "pending") {
				t.Fatal(pending, err)
			}
			if err := os.WriteFile(path, []byte(`{"unexpected":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.nginxInventorySelectionPending(); err == nil {
				t.Fatal("damaged guard advertised as committed")
			}
		})
	}
}

func TestNginxInventoryReadWaitsForSharedMutationLock(t *testing.T) {
	s, _, _ := nginxRecoveryFixture(t, "pending")
	lock, err := nginxLockContext(context.Background(), s.Config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if finish, _, err := s.lockNginxInventory(ctx); !errors.Is(err, context.DeadlineExceeded) {
		if finish != nil {
			finish()
		}
		t.Fatal("inventory read through an active writer", err)
	}
	lock.Close()
	finish, pending, err := s.lockNginxInventory(context.Background())
	if err != nil || !pending {
		t.Fatal(pending, err)
	}
	finish()
}

func TestWAFProgramIdentityUsesFixedBinaryNotVersionString(t *testing.T) {
	if wafNginxProgramID("/usr/sbin/nginx") != "nginx-system" {
		t.Fatal("legacy system program lost identity")
	}
	for _, r := range runtimecatalog.Nginx {
		if got := wafNginxProgramID(r.CLI()); got != r.ID {
			t.Fatal(got, r.ID)
		}
	}
	for _, path := range []string{"", "/tmp/nginx", "/usr/sbin/nginx --help"} {
		if got := wafNginxProgramID(path); got != "" {
			t.Fatal("unmanaged program inferred", got)
		}
	}
}
