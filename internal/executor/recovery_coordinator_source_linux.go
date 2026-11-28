//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The caller owns the original import lock for the entire execution. These
// additional locks prevent staging/precheck or another scrypt authentication
// from overlapping the restore. Release them only after the worker finishes.
func (w *recoveryImportWork) authenticateCoordinatorSource(ctx context.Context, password string) (source recoveryCoordinatorSource, release func(), err error) {
	release = func() {}
	if w.lock == nil || unix.Flock(int(w.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return source, release, errors.New("original import execution lock is not owned")
	}
	if err = validateBackupPassphrase(password); err != nil {
		return source, release, err
	}
	if err = ctx.Err(); err != nil {
		return source, release, err
	}
	j, err := w.read()
	if err != nil {
		return source, release, err
	}
	if j.Status.State != "uploaded" || j.Completed == nil {
		return source, release, errors.New("original recovery import is not complete")
	}
	f, err := w.file(j)
	if err != nil {
		return source, release, err
	}
	f.Close()
	stageLock, err := w.stageLock()
	if err != nil {
		return source, release, err
	}
	var auth *os.File
	keep := false
	defer func() {
		if !keep {
			stageLock.Close()
			if auth != nil {
				auth.Close()
			}
		}
	}()
	if err = unix.Flock(int(stageLock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return source, release, errors.New("original recovery stage is active")
	}
	if err = w.checkDirectory(); err != nil {
		return source, release, err
	}
	staged, err := w.readStage(j)
	if err != nil {
		return source, release, err
	}
	if staged.Status.State != "verified" || staged.StagedDirectory == nil {
		return source, release, errors.New("original recovery stage is not authenticated")
	}
	parent, err := openPrivateBackupRoot(filepath.Dir(w.path))
	if err != nil {
		return source, release, err
	}
	auth, err = openRootPathNoLinksRootFile(parent, "authenticate.lock")
	parent.Close()
	if err != nil {
		return source, release, err
	}
	if err = unix.Flock(int(auth.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return source, release, errors.New("another collection authentication is active")
	}
	// Check the same staged inode map before and after complete cipher/member
	// authentication. A prior verified flag is never a password substitute.
	bound := recoveryImportPrecheckJournal{StagedDirectory: *staged.StagedDirectory, Files: staged.Files}
	if err = w.validatePrecheckSource(bound); err != nil {
		return source, release, err
	}
	verified, err := verifyExistingRecoveryStage(ctx, filepath.Join(w.path, "collection.prset.age"), password, filepath.Join(w.path, "stage-work/staged"))
	if err != nil {
		return source, release, errors.New("original collection authentication failed")
	}
	if verified.CipherSHA256 != j.Status.SHA256 || verified.CipherBytes != j.Status.Bytes || verified.SnapshotSHA256 != staged.Status.SnapshotSHA256 {
		return source, release, errors.New("authenticated collection differs from original import")
	}
	if err = w.validatePrecheckSource(bound); err != nil {
		return source, release, err
	}
	f, err = w.file(j)
	if err != nil {
		return source, release, err
	}
	f.Close()
	files := make(map[string]recoveryImportIdentity, len(staged.Files))
	for name, identity := range staged.Files {
		files[name] = identity
	}
	source = recoveryCoordinatorSource{ImportID: j.Status.ID, CipherSHA256: j.Status.SHA256, SnapshotSHA256: staged.Status.SnapshotSHA256, CipherIdentity: *j.Completed, StagedDirectory: *staged.StagedDirectory, Files: files}
	if !validCoordinatorSource(source) {
		return source, release, errors.New("authenticated coordinator source incomplete")
	}
	keep = true
	release = func() { stageLock.Close(); auth.Close() }
	return source, release, nil
}
