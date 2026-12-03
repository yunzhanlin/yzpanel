//go:build linux

package executor

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"local/panel/internal/core"
)

func StartMemcachedUnixResourceRecovery(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for ctx.Err() == nil {
			recoverMemcachedUnixResources(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func recoverMemcachedUnixResources(ctx context.Context) {
	entries, err := os.ReadDir(dockerProjects)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		id := entry.Name()
		if !entry.IsDir() || !core.ValidID(id) {
			continue
		}
		marker, err := os.Lstat(filepath.Join(dockerProjects, id, memcachedUnixProjectMarker))
		if err != nil || !marker.Mode().IsRegular() {
			continue
		}
		bound, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = withDockerMutation(bound, func(active context.Context) error {
			project, err := openMemcachedUnixProjectOriginal(active, id)
			if err != nil {
				return err
			}
			defer project.Close()
			if project.head.Phase != "committed" {
				return nil
			}
			account, err := memcachedUnixOriginalAccount(active, project)
			if err != nil {
				return err
			}
			retired, _, err := memcachedUnixRetiredState(active, project, account)
			if err != nil || retired != nil {
				return err
			}
			return restoreMemcachedUnixSwapLimit(active, project, account)
		})
		cancel()
	}
}

// Docker can restore a running container after boot without reapplying its
// declared swap limit. Reapply just the existing declaration. Keep the full
// running-state gate in inventory and the workspace until the kernel agrees.
func restoreMemcachedUnixSwapLimit(ctx context.Context, project *memcachedUnixProjectOriginal, account memcachedUnixAccount) error {
	metadata, raw, pid, _, err := memcachedUnixWorkspaceState(ctx, project, account)
	if err != errMemcachedUnixSwapUnset {
		return err
	}
	fingerprint, err := memcachedUnixRuntimeFingerprint(raw)
	if err != nil {
		return err
	}
	dir, err := core.MemcachedUnixDirectory(metadata.ID, project.head.Operation.SiteID)
	if err != nil {
		return err
	}
	socketPath := filepath.Join(dir, "cache.sock")
	if err := memcachedUnixReadyAt(ctx, socketPath, pid, account); err != nil {
		return err
	}
	_, raw, currentPID, _, err := memcachedUnixWorkspaceState(ctx, project, account)
	if err != errMemcachedUnixSwapUnset {
		return err
	}
	current, err := memcachedUnixRuntimeFingerprint(raw)
	currentAccount, accountErr := memcachedUnixOriginalAccount(ctx, project)
	if err != nil || current != fingerprint || currentPID != pid || accountErr != nil || currentAccount != account {
		return errMemcachedUnix
	}
	limits := struct{ Memory, MemorySwap int64 }{192 << 20, 192 << 20}
	status, _, err := memcachedRetentionDaemon(ctx, http.MethodPost, "/containers/"+project.head.ContainerID+"/update", limits)
	if err != nil || status != http.StatusOK {
		log.Printf("Memcached swap limit correction not confirmed for project %s", metadata.ID)
		return errMemcachedUnix
	}
	_, raw, currentPID, state, err := memcachedUnixWorkspaceState(ctx, project, account)
	if err != nil {
		return err
	}
	current, err = memcachedUnixRuntimeFingerprint(raw)
	if err != nil || state != "running" || currentPID != pid || current != fingerprint || memcachedUnixReadyAt(ctx, socketPath, pid, account) != nil {
		return errMemcachedUnix
	}
	log.Printf("Memcached swap limit restored for project %s", metadata.ID)
	return nil
}
