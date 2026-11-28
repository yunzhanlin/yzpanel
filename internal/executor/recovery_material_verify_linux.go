//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func verifyRecoveryCertificateFiles(ctx context.Context, base string, plan recoveryCertificatePlan) error {
	if len(plan) == 0 {
		return nil
	}
	parent, e := openPrivateBackupRoot(base)
	if e != nil {
		return e
	}
	defer parent.Close()
	for id, files := range plan {
		d, e := openPrivateBackupChild(parent, id)
		if e != nil {
			return e
		}
		for _, name := range []string{"chain.pem", "key.pem", "manifest.json"} {
			var exists bool
			exists, e = recoveryCertificateExisting(ctx, d, name, files[name])
			if e != nil || !exists {
				d.Close()
				return errors.New("completed certificate material differs or is missing")
			}
		}
		d.Close()
	}
	return ctx.Err()
}

func verifyRecoveryBackupFiles(ctx context.Context, v verifiedSystemBundle, m recoverySetManifest) error {
	_, candidates, e := recoveryScopeInventory(ctx, v, m.Scope)
	if e != nil {
		return e
	}
	expected, e := recoverySetMembers(candidates)
	if e != nil {
		return e
	}
	// Authentication already bound m, but a verifier must not accidentally
	// accept an incomplete caller-supplied plan as a completed restore.
	want, _ := json.Marshal(expected)
	got, _ := json.Marshal(m.Members)
	if string(want) != string(got) {
		return errors.New("completed backup coverage differs")
	}
	for _, c := range candidates {
		f, e := openRecoveryCandidate(ctx, c)
		if e != nil {
			return e
		}
		if e = f.Close(); e != nil {
			return e
		}
	}
	return nil
}

func verifyRecoveryEvidenceFiles(ctx context.Context, base string, files map[string][]byte, m recoveryEvidenceManifest) error {
	d, e := openPrivateBackupRoot(base)
	if e != nil {
		return e
	}
	defer d.Close()
	r, e := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(d.Fd())))
	if e != nil {
		return e
	}
	defer r.Close()
	raw, e := marshalRecoveryEvidenceManifest(m)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(raw)
	items := map[string][]byte{"manifest-" + hex.EncodeToString(sum[:]) + ".json": raw}
	for n, b := range files {
		items[n] = b
	}
	for name, data := range items {
		if name == "." || filepath.Clean(name) != name || filepath.IsAbs(name) {
			return errors.New("invalid evidence verification path")
		}
		parent, e := openRootPathNoLinks(r, filepath.Dir(name), os.O_RDONLY|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		sum := sha256.Sum256(data)
		exists, e := recoveryBackupExisting(ctx, parent, filepath.Base(name), int64(len(data)), hex.EncodeToString(sum[:]))
		parent.Close()
		if e != nil || !exists {
			return errors.New("completed evidence file differs or is missing")
		}
	}
	return ctx.Err()
}
