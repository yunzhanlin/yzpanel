//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

// Historical metadata regressions now use the same planner, guard publisher,
// confirmer and transaction as normal 2.6 updates. Timer/activation adapters
// are private fixtures; this is not installed systemd or native acceptance.
func applyWAFMetadataUpgradeFixture(t *testing.T, s *Service) error {
	t.Helper()
	ctx := context.Background()
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return err
	}
	defer lock.Close()
	status := s.softwareStatusWithWAFLock(ctx, "nginx-waf", lock)
	if !status.Installed || !status.Healthy {
		return errors.New("historical source health rejected")
	}
	m, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		return err
	}
	in := core.WAFUpgradeRequest{JobID: core.ID(), AttemptID: core.ID(), Version: core.WAFVersion}
	g, err := s.planWAFSoftwareUpgrade(in, m, "nginx-system", wafEngineBuildRecord{})
	if err != nil {
		return err
	}
	if g.WAF.SoftwareMode != "metadata" {
		return errors.New("historical fixture must not activate native rules")
	}
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	save := func(g nginxGuard) error {
		if err := validateNginxGuard(s, g); err != nil {
			return err
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return err
		}
		return atomicWrite(filepath.Join(dir, g.JobID+".json"), raw, 0600)
	}
	_, err = executeNginxSwitchTransaction(ctx, g, core.ApplyResult{}, nginxSwitchActions{
		Save: save, Timer: func(context.Context, bool) error { return nil },
		Publish:  func(ctx context.Context) error { return s.publishNginxWAFFiles(ctx, g) },
		Activate: func(context.Context) error { return nil },
		Verify:   func(ctx context.Context) error { return s.confirmNginxWAFSwitch(ctx, g) },
		Restore: func(_ context.Context, g nginxGuard) error {
			if err := s.restoreNginxWAFGuardFiles(g); err != nil {
				return err
			}
			g.State = "rolled_back"
			return save(g)
		},
	})
	return err
}
