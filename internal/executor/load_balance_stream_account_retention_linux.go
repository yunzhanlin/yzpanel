//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
)

const loadBalanceStreamRetainedAccountsRoot = "/var/lib/panel-executor/load-balance-stream-retained-identities"

type loadBalanceStreamRetainedIntent struct {
	job       string
	directory os.FileInfo
	intent    os.FileInfo
}

func loadBalanceStreamRetainedIntentMatches(raw, seedRaw []byte, grant core.LoadBalanceStreamInstallAuthority) bool {
	intent, err := decodeLoadBalanceStreamAccountIntent(raw)
	seed, seedErr := loadbalancestream.DecodeInstallationSeed(seedRaw)
	return err == nil && seedErr == nil && intent.JobID == grant.JobID &&
		intent.ActorID == grant.ActorID && intent.ManifestSHA == grant.ManifestSHA256 &&
		intent.Nonce == seed.Nonce && intent.ConfigurationSHA == seed.EmptyConfigurationSHA
}

// The caller holds the dispatcher leases and the original journal lock
// after proving complete native quiescence. Move the entire private directory
// with no overwrite, so a crash leaves either the original or its archive.
// Retiring the old record does not authorize an account operation.
func retireLoadBalanceStreamAccountIntent(ctx context.Context, parent string, original loadBalanceStreamRetainedIntent, authorize, absent func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil || !core.ValidID(original.job) ||
		original.directory == nil || original.intent == nil || authorize == nil || absent == nil || authorize(ctx) != nil {
		return errLoadBalanceStreamAccount
	}
	r := &programQueueReader{ctx: ctx, root: "/"}
	root, err := r.queueDirectory(strings.TrimPrefix(parent, "/"), false)
	if err != nil || root == nil {
		return errLoadBalanceStreamAccount
	}
	defer root.Close()
	source := filepath.Base(loadBalanceStreamAccountStorePath)
	store, err := openLoadBalanceStreamAccountStoreAt(filepath.Join(parent, source))
	if err != nil {
		return err
	}
	defer store.root.Close()
	intent, err := store.read("account-intent.json")
	if err != nil {
		return err
	}
	defer intent.close()
	value, err := decodeLoadBalanceStreamAccountIntent(intent.bytes())
	if err != nil || value.JobID != original.job || !programQueueSame(original.directory, store.before) {
		return errLoadBalanceStreamAccount
	}
	if _, err := store.root.Lstat("account.json"); !errors.Is(err, os.ErrNotExist) {
		return errLoadBalanceStreamAccount
	}
	archive := filepath.Base(loadBalanceStreamRetainedAccountsRoot)
	if _, err := root.Lstat(archive); errors.Is(err, os.ErrNotExist) {
		if authorize(ctx) != nil || root.Mkdir(archive, 0700) != nil {
			return errLoadBalanceStreamAccount
		}
		directory, err := root.OpenFile(archive, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer directory.Close()
		if authorize(ctx) != nil || !streamRetentionDirectoryCurrent(directory, filepath.Join(parent, archive)) ||
			directory.Chown(0, 0) != nil || directory.Sync() != nil || ruleFeedStoreSync(root) != nil {
			return errLoadBalanceStreamAccount
		}
	} else if err != nil {
		return err
	}
	destination, err := streamJournalAnchor(filepath.Join(parent, archive))
	if err != nil {
		return err
	}
	defer destination.Close()
	from, err := root.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := destination.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	if authorize(ctx) != nil || absent(ctx) != nil {
		return errLoadBalanceStreamAccount
	}
	if _, err := store.root.Lstat("account.json"); !errors.Is(err, os.ErrNotExist) {
		return errLoadBalanceStreamAccount
	}
	visibleIntent, err := store.root.Lstat("account-intent.json")
	if err != nil || !programQueueSame(original.intent, visibleIntent) || !store.closed() || !intent.current() ||
		!streamRetentionDirectoryCurrent(from, parent) || !streamRetentionDirectoryCurrent(to, filepath.Join(parent, archive)) ||
		authorize(ctx) != nil ||
		unix.Renameat2(int(from.Fd()), source, int(to.Fd()), original.job, unix.RENAME_NOREPLACE) != nil ||
		to.Sync() != nil || from.Sync() != nil {
		return errLoadBalanceStreamAccount
	}
	return nil
}

func streamRetentionDirectoryCurrent(f *os.File, path string) bool {
	held, heldErr := f.Stat()
	visible, visibleErr := os.Lstat(path)
	return heldErr == nil && visibleErr == nil && held.IsDir() && programQueueSame(held, visible) &&
		threatIDSTrustedParents(path, false) == nil
}
