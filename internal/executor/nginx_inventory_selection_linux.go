//go:build linux

package executor

import (
	"context"
	"path/filepath"
	"strings"
)

func (s *Service) lockNginxInventory(ctx context.Context) (func(), bool, error) {
	lock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return nil, false, err
	}
	pending, err := s.nginxInventorySelectionPending()
	if err != nil {
		lock.Close()
		return nil, false, err
	}
	return func() { lock.Close() }, pending, nil
}

// Called with the shared web lock held. An interrupted guard may leave the
// selector on either side of a transaction; do not advertise it as committed.
func (s *Service) nginxInventorySelectionPending() (bool, error) {
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	paths, err := nginxGuardPaths(dir)
	if err != nil {
		return false, err
	}
	pending := false
	for _, p := range paths {
		g, err := readNginxGuardWithService(s, dir, strings.TrimSuffix(filepath.Base(p), ".json"))
		if err != nil {
			return false, err
		}
		pending = pending || g.State == "pending"
	}
	return pending, nil
}
